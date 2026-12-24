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

Pure changes of STRUCTURE are not privileged ops. When ``operation`` carries the whole statement and EVERY statement in
it fully matches the small grammar below, it is stored as 3 Update (medium), or as 4 Delete (critical) if a column is
dropped. Anything else keeps the keyword classification, so a bare command tag ("ALTER TABLE"), an unknown clause,
a CASCADE, a backslash in a quoted value or an odd comment is still a privileged op when it says ALTER.
FOREIGN KEY, REFERENCES and CHECK are not in the grammar.

SET ROLE and SET SESSION AUTHORIZATION at the start of any statement are privileged ops, however little of the rest is
understood (_switches_role). SET ROLE NONE, RESET ROLE and SET SESSION AUTHORIZATION DEFAULT are not: they only go
back to the rights the login already had.

Raw bus payload ``raw`` is a DB-audit event dict, e.g.::

    {"operation": "GRANT", "object": "customers", "user": "dba_svc",
     "host": "db-prod-01", "ipAddress": "10.4.4.9", "timestamp": 1750000100000}
"""
from __future__ import annotations

import json
import re
import time
from typing import Optional

from .base import Parser, SEV_INFO, SEV_BY_CATEGORY, status_from_outcome
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS = 6005  # Datastore Activity

# operation keyword -> (activity_id, severity), used when _by_statement() does not decide. GRANT/ALTER/REVOKE are privileged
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

# -- statement reading ---------------------------------------------------------
# Deliberately an allow-list: a statement is downgraded only when every token of it is understood.

_TOKEN = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<comment>/\*(?!!|m!).*?\*/|--(?=\s|$)[^\r\n]*)"   # /*! .. */ is executed by MySQL: not a comment
    r"|(?P<str>'(?:[^'\\]|'')*')"
    r'|(?P<quoted>"(?:[^"\\]|"")*"|`[^`\\]*`|\[[^\]\\]+\])'
    r"|(?P<word>[^\W\d][\w$]*)"
    r"|(?P<num>\d+(?:\.\d+)?)"
    r"|(?P<punct>::|[(),;.]|-(?!-))",
    re.DOTALL,
)
# A comment naming one of these may be a statement a collector folded into it (lost line break): do not trust it.
_RISKY_COMMENT = re.compile(
    r"/\*|grant|revoke|deny|owner|role|security|policy|user|login|alter|authorization|password|rls|mask")

_TYPES = frozenset(
    "int integer bigint smallint tinyint text varchar varchar2 nvarchar nvarchar2 char nchar character numeric decimal "
    "number boolean bool date time timestamp timestamptz datetime datetime2 uuid json jsonb bytea blob clob nclob "
    "float real double serial bigserial bit money".split())
_CONSTANTS = frozenset("null true false current_timestamp current_date sysdate".split())


def _statements(sql: str) -> Optional[list[list[str]]]:
    """``sql`` (lower case) as one token list per ";"-separated statement; None if any part is not understood.
    Quoted names collapse to '"' and string literals to "'", so no keyword inside them is ever read as one."""
    out: list[list[str]] = [[]]
    pos = 0
    while pos < len(sql):
        m = _TOKEN.match(sql, pos)
        if not m:
            return None
        pos = m.end()
        kind, text = m.lastgroup, m.group()
        if kind == "comment":
            if _RISKY_COMMENT.search(text[2:]):
                return None
        elif kind != "ws":
            if text == ";":
                out.append([])
            else:
                out[-1].append({"str": "'", "quoted": '"'}.get(kind or "", text))
    return [s for s in out if s]


# -- role switches -------------------------------------------------------------
# The opposite bias to the allow-list above: what is not understood is stepped over, never a reason to give up.

_SKIP = re.compile(r"\s+|/\*m?!\d*|\*/")   # /*! .. */ is executed by MySQL: only its markers are skipped
_WORD = re.compile(r"\w+|::|.", re.DOTALL)
_LINE_COMMENT = re.compile(r"--[^\r\n]*")


def _enclosed(backslash_escapes: bool) -> list[tuple[str, re.Pattern]]:
    esc = r"|\\." if backslash_escapes else ""
    return [(start, re.compile(pattern, re.DOTALL)) for start, pattern in (
        ("/*", r"/\*.*?\*/"),
        ("'", r"'(?:[^'\\]|''" + (esc or r"|\\") + r")*'"),
        ('"', r'"(?:[^"\\]|""' + (esc or r"|\\") + r')*"'),
        ("`", r"`[^`]*`"),
        ("[", r"\[(?:[^\]]|\]\])*\]"),
        ("$$", r"\$\$.*?\$\$"),
    )]


# A backslash in a quoted value is an escape in MySQL and a plain character in standard SQL: both are read.
_ENCLOSED = (_enclosed(False), _enclosed(True))


def _lenient_statements(sql: str, enclosed: list[tuple[str, re.Pattern]]) -> list[list[str]]:
    out: list[list[str]] = [[]]
    unclosed: set[str] = set()   # no second search for a closer that is missing: keeps this linear
    pos = 0
    while pos < len(sql):
        m = _SKIP.match(sql, pos)
        if not m and sql.startswith("--", pos) and (not out[-1] or not sql[pos + 2:pos + 3].strip()):
            m = _LINE_COMMENT.match(sql, pos)
        if m:
            pos = m.end()
            continue
        for start, pattern in enclosed:
            if start not in unclosed and sql.startswith(start, pos):
                m = pattern.match(sql, pos)
                if m:
                    break
                unclosed.add(start)
        if m:
            if m.group()[:2] != "/*":
                out[-1].append("'")
        else:
            m = _WORD.match(sql, pos)
            assert m   # "." with DOTALL matches any character
            if m.group() == ";":
                out.append([])
            else:
                out[-1].append(m.group())
        pos = m.end()
    return out


def _switches_role(sql: str) -> bool:
    """Does any statement begin by switching whose permissions apply?"""
    for enclosed in _ENCLOSED:
        for t in _lenient_statements(sql, enclosed):
            if t[:1] != ["set"]:
                continue
            i = 1
            if t[i:i + 1] == ["local"] or (t[i:i + 1] == ["session"] and t[i + 1:i + 2] != ["authorization"]):
                i += 1
            if t[i:i + 1] == ["role"]:
                i += 2 if t[i + 1:i + 2] in (["to"], ["="]) else 1
                if t[i:i + 1] != ["none"]:
                    return True
            elif t[i:i + 2] == ["session", "authorization"] and t[i + 2:i + 3] != ["default"]:
                return True
    return False


class _Statement:
    """Cursor over one statement's tokens."""

    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> str:
        return self.tokens[self.i] if self.i < len(self.tokens) else ""

    def take(self, *words: str) -> bool:
        """Consume exactly this word sequence, or nothing."""
        if self.tokens[self.i:self.i + len(words)] != list(words):
            return False
        self.i += len(words)
        return True

    def name(self) -> bool:
        while True:
            t = self.peek()
            if not (t == '"' or t[:1].isalpha() or t[:1] == "_"):
                return False
            self.i += 1
            if not self.take("."):
                return True

    def listed(self, item) -> bool:
        """"(" item {"," item} ")"."""
        if not self.take("("):
            return False
        while item():
            if not self.take(","):
                return self.take(")")
        return False

    def number(self) -> bool:
        if not self.peek()[:1].isdigit():
            return False
        self.i += 1
        return True

    def data_type(self) -> bool:
        base = self.peek()
        if base not in _TYPES:
            return False
        self.i += 1
        if base == "double":
            self.take("precision")
        elif base == "character":
            self.take("varying")
        if self.take("("):
            if not (self.take("max") or self.number()):
                return False
            if not (self.take("byte") or self.take("char")) and self.take(",") and not self.number():
                return False
            if not self.take(")"):
                return False
        self.take("unsigned")
        if base in ("time", "timestamp") and (self.take("with") or self.take("without")):
            return self.take("time", "zone")
        return True

    def value(self) -> bool:
        if self.take("'") or self.take("n", "'"):
            return self.data_type() if self.take("::") else True
        if self.take("now", "(", ")") or self.take("getdate", "(", ")"):
            return True
        if self.peek() in _CONSTANTS:
            self.i += 1
            return True
        self.take("-")
        return self.number()

    def column(self) -> bool:
        """name type [NULL | NOT NULL | DEFAULT constant | UNIQUE | PRIMARY KEY | AUTO_INCREMENT |
        COMMENT 'text' | FIRST | AFTER name]..."""
        if not (self.name() and self.data_type()):
            return False
        while True:
            if self.take("default"):
                if not self.value():
                    return False
            elif self.take("after"):
                if not self.name():
                    return False
            elif self.take("comment"):
                if not self.take("'"):
                    return False
            elif not (self.take("not", "null") or self.take("null") or self.take("unique")
                      or self.take("primary", "key") or self.take("auto_increment") or self.take("first")):
                return True

    def key_columns(self) -> bool:
        def key() -> bool:
            if not self.name():
                return False
            _ = self.take("asc") or self.take("desc")
            return True
        return self.listed(key)

    def another_column(self) -> bool:
        """", name" of DROP COLUMN a, b -- only when the statement or the next action follows, so that
        ", OWNER TO x" is never taken for a column."""
        start = self.i
        if self.take(",") and self.name() and self.peek() in ("", ",", "restrict"):
            return True
        self.i = start
        return False

    def action(self) -> Optional[str]:
        """One ALTER TABLE action: "change", "destroy", or None when it is not a known structure change."""
        ok = False
        if self.take("add"):
            named = self.take("constraint")
            if named and not self.name():
                return None
            if self.take("primary", "key") or self.take("unique"):
                ok = self.key_columns()
            elif self.take("index") or self.take("key"):
                if self.peek() != "(":
                    self.name()
                ok = self.key_columns()
            elif not named:
                self.take("column")
                self.take("if", "not", "exists")
                ok = self.listed(self.column) if self.peek() == "(" else self.column()
        elif self.take("drop"):
            destroys = self.take("column")
            if destroys or self.take("constraint") or self.take("index"):
                self.take("if", "exists")
                ok = self.name()
                while ok and destroys and self.another_column():
                    pass
                self.take("restrict")   # CASCADE can take views and row-security policies along: stays unknown
                if ok and destroys:
                    return "destroy"
        elif self.take("rename"):
            if self.take("column"):
                ok = self.name() and self.take("to") and self.name()
            else:
                ok = self.take("to") and self.name()
        elif self.take("alter"):
            self.take("column")
            if not self.name():
                return None
            if self.take("set", "default"):
                ok = self.value()
            elif self.take("drop", "default") or self.take("set", "not", "null") or self.take("drop", "not", "null"):
                ok = True
            else:
                _ = self.take("set", "data", "type") or self.take("type")
                ok = self.data_type()
                _ = self.take("not", "null") or self.take("null")
        elif self.take("modify"):
            self.take("column")
            ok = self.listed(self.column) if self.peek() == "(" else self.column()
        elif self.take("change"):
            self.take("column")
            ok = self.name() and self.column()
        return "change" if ok else None

    def structure(self) -> Optional[str]:
        """The whole statement as a structure change: "change", "destroy", or None."""
        effect = "change"
        if self.take("alter", "table"):
            self.take("if", "exists")
            self.take("only")
            if not self.name():
                return None
            while True:
                action = self.action()
                if action is None:
                    return None
                if action == "destroy":
                    effect = "destroy"
                if not self.take(","):
                    break
        elif self.take("create", "index") or self.take("create", "unique", "index"):
            self.take("concurrently")
            self.take("if", "not", "exists")
            if self.peek() != "on":
                self.name()
            if not (self.take("on") and self.name() and self.key_columns()):
                return None
        elif self.take("create", "table"):
            self.take("if", "not", "exists")
            if not (self.name() and self.listed(self.column)):
                return None
        else:
            return None
        return effect if self.i == len(self.tokens) else None


def _by_statement(operation: str) -> Optional[tuple[int, int]]:
    """(activity_id, severity) read from the statement(s), or None to keep the keyword classification."""
    if _switches_role(operation):
        return 5, SEV_BY_CATEGORY["privilege"]
    statements = _statements(operation)
    if not statements:
        return None
    effects = [_Statement(tokens).structure() for tokens in statements]
    if None in effects:
        return None
    if "destroy" in effects:
        return 4, SEV_BY_CATEGORY["destroy"]
    return 3, SEV_BY_CATEGORY["modify"]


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
        read = _by_statement(operation)
        if read:
            activity_id, severity_id = read
        else:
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
