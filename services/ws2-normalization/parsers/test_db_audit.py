"""Unit tests for the db_audit parser.

Run with:
    C:/Python313/python.exe services/ws2-normalization/parsers/test_db_audit.py
"""
from __future__ import annotations

import random
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(SERVICES))

from shared.ocsf import validate  # noqa: E402
from parsers import db_audit  # noqa: E402
from parsers.db_audit import DbAuditParser, _switches_role  # noqa: E402

PARSER = DbAuditParser()

sys.path.insert(0, str(SERVICES / "ws4-detection"))
from engine import load_rules  # noqa: E402
from scoring import Scorer  # noqa: E402

ROOT = SERVICES.parent
RULES = load_rules(ROOT / "contracts" / "rules")
SCORER = Scorer(ROOT / "contracts" / "scoring.yaml")
PRIV_RULE = "2a9d7b41-5e6c-4f88-bb12-3c0a1e7d4f02"  # bank_db_priv_esc.yml


def _detect(operation):
    """(event, ids of matched rules, score) through parser, rule engine and scorer."""
    event = PARSER.parse(_raw({"operation": operation, "object": "accounts", "user": "app_owner",
                               "host": "db-prod-01", "timestamp": 1750000100000}))
    matched = [r for r in RULES if r.evaluate(event)]
    return event, [r.id for r in matched], SCORER.score(matched, event)


def _raw(rec, meta=None):
    return {"source_type": "db_audit", "raw": rec, "meta": meta or {}}


class TestDbAuditParser(unittest.TestCase):

    def test_grant_is_privileged_op(self):
        """This is the exact case bank_db_priv_esc.yml needs: class 6005,
        activity_id 5, sector bank."""
        event = PARSER.parse(_raw({
            "operation": "GRANT", "object": "customers", "user": "dba_svc",
            "host": "db-prod-01", "ipAddress": "10.4.4.9", "timestamp": 1750000100000,
        }))
        self.assertIsNotNone(event)
        self.assertEqual(event["class_uid"], 6005)
        self.assertEqual(event["activity_id"], 5)
        self.assertEqual(event["type_uid"], 600505)
        self.assertEqual(event["siem"]["sector"], "bank")
        self.assertEqual(event["actor"]["user"]["name"], "dba_svc")
        self.assertEqual(event["dst_endpoint"]["hostname"], "db-prod-01")
        self.assertEqual(validate(event), [])

    def test_select_is_query(self):
        event = PARSER.parse(_raw({"operation": "SELECT", "user": "reporting_svc"}))
        self.assertEqual(event["activity_id"], 1)
        self.assertEqual(validate(event), [])

    def test_revoke_and_alter_also_privileged(self):
        for op in ("REVOKE", "ALTER TABLE"):
            with self.subTest(op=op):
                event = PARSER.parse(_raw({"operation": op, "user": "x"}))
                self.assertEqual(event["activity_id"], 5)

    def test_harmless_add_column_raises_no_critical_alert(self):
        event, matched, score = _detect("ALTER TABLE accounts ADD COLUMN note text")
        self.assertNotIn(PRIV_RULE, matched)
        self.assertEqual((event["activity_id"], event["severity_id"], score), (3, 3, 0))
        self.assertEqual(validate(event), [])

    def test_permission_changes_keep_the_critical_alert(self):
        for op in (
            "GRANT SELECT ON accounts TO bob",
            "REVOKE ALL ON accounts FROM bob",
            "CREATE USER eve IDENTIFIED BY x",
            "ALTER USER eve WITH SUPERUSER",
            "ALTER ROLE app BYPASSRLS",
            "ALTER LOGIN sa ENABLE",
            "ALTER SERVER ROLE sysadmin ADD MEMBER eve",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA s GRANT SELECT ON TABLES TO eve",
            "ALTER TABLE accounts OWNER TO eve",
            "ALTER TABLE accounts DISABLE ROW LEVEL SECURITY",
            "ALTER TABLE accounts NO FORCE ROW LEVEL SECURITY",
            "ALTER SECURITY POLICY p WITH (STATE = OFF)",
            "ALTER SYSTEM SET audit_trail = none",
            "ALTER SESSION SET current_schema = sys",
            "SET ROLE admin",
            "set local role admin",
            "SET SESSION ROLE admin",
            "SET SESSION AUTHORIZATION postgres",
            "set session session authorization postgres",
            "SELECT 1; SET ROLE admin",
            "ALTER TABLE t ADD COLUMN a int; SET ROLE admin",
        ):
            with self.subTest(op=op):
                event, matched, score = _detect(op)
                self.assertEqual((event["activity_id"], event["severity_id"]), (5, 5))
                self.assertIn(PRIV_RULE, matched)
                self.assertGreaterEqual(score, 80)

    def test_role_switch_alerts_even_when_the_rest_is_not_understood(self):
        for op in (
            "SET ROLE admin; SELECT * FROM accounts",
            "SET ROLE admin -- as user",
            "SET ROLE admin /* app user */",
            "SET ROLE 'admin'@'%'",
            "SET SESSION AUTHORIZATION 'bob'@'x'",
            "SET ROLE",
            "SET ROLE ALL",
            "SET ROLE DEFAULT",
            "SET role = admin",
            "SET role TO 'admin'",
            "SET ROLE none_admin",
            "set/* grant */role admin",
            "-- as user\nSET ROLE admin",
            "--role\nSET ROLE admin",
            "/* app user */ SET LOCAL ROLE admin # c",
            "SET SESSION ROLE admin @ $",
            "SET ROLE admin /* unterminated",
            "SET ROLE 'unterminated",
            "SELECT $1; SET ROLE admin",
            "SELECT 'a' FROM t WHERE x = 1; SET ROLE admin; SELECT [b] FROM `c`",
            "SELECT 'it\\'s'; SET ROLE admin; SELECT 'x'",             # MySQL escape
            "SELECT 'c:\\'; SET ROLE admin",                            # standard SQL backslash
            "SELECT 1 --1; SET ROLE admin",                             # MySQL: not a comment
            "-- x\rSET SESSION AUTHORIZATION bob",
            "SELECT 1 -- x\n; SET ROLE admin",
            "/*! SET ROLE admin */",
            "/*!50100 SET ROLE admin */",
            "SELECT '/*'; SET ROLE admin",
            "SELECT [a; SET ROLE admin",
            "SELECT ARRAY[ARRAY[1]]; SET ROLE admin; SELECT a[1]",
            "SELECT 1; # note\nSET ROLE admin",
            "SELECT 1 AS $$; SET ROLE admin; SELECT 1 AS $$",            # MySQL: "$$" is a name there
            "SELECT E'\\'', 'x\\'; SET ROLE admin; SELECT '1'",            # PostgreSQL E'..' beside a plain string
            "SELECT q'[']' FROM dual; SET ROLE admin; SELECT 'x'",       # Oracle
        ):
            with self.subTest(op=op):
                event, matched, _ = _detect(op)
                self.assertEqual((event["activity_id"], event["severity_id"]), (5, 5))
                self.assertIn(PRIV_RULE, matched)

    def test_words_that_are_no_role_switch_do_not_alert(self):
        for op in (
            "SET ROLE NONE",
            "set local role none; SELECT 1",
            "SET role = none",
            "RESET ROLE",
            "SET SESSION AUTHORIZATION DEFAULT",
            "SET search_path = role",
            "SELECT 'x; SET ROLE admin'",
            "SELECT 'it''s; SET ROLE admin'",
            'SELECT 1 AS "a; SET ROLE admin"',
            "SELECT 1 AS `a; SET ROLE admin`",
            "SELECT 1 AS [a; SET ROLE admin]",
            "SELECT $tag$ set role admin $tag$",
            "SELECT 1 -- ; SET ROLE admin",
            "--x; SET ROLE admin",
            "SELECT 1 /* ; SET ROLE admin */",
            "/* SET ROLE admin */ SELECT 1",
            "UPDATE t SET role = 'admin'",
        ):
            with self.subTest(op=op):
                event, matched, _ = _detect(op)
                self.assertNotEqual(event["activity_id"], 5)
                self.assertNotIn(PRIV_RULE, matched)

    # Quotes and comments as at least one database reads them; {} takes the words put inside.
    CONSTRUCTS = (
        "'{}'", "'it''s {}'", "'a\\' {}'", "'c:\\'", "e'a\\' {}'", '"{}"', '"a\\"', "`{}`",
        "[{}]", "[a]]b {}]", "array[array[1]]", "a[1]",
        "1 # {}\n", "1 # '\n", "1 -- {}\n", "1 --{}\n", "1 --1",
        "1 /* {} */", "1 /* a /* b */ {} */", "1 /* /* */", "1 /* ' */",
        "$$ {} $$", "$tag$ ' {} $tag$", "q'[ ' {} ]'",
    )

    def test_a_switch_behind_any_two_constructs_alerts(self):
        # One literal needs "\\" to escape, the other needs it not to: no database reads both, so none runs the switch.
        escaping, literal = {"'a\\' {}'"}, {"'c:\\'", '"a\\"'}
        for first in self.CONSTRUCTS:
            for second in self.CONSTRUCTS:
                if {first, second} & escaping and {first, second} & literal:
                    continue
                op = (f"SELECT {first.format('x')}, {second.format('x')}; SET ROLE admin; "
                      "SELECT b[1] /* ' \" ` ] */").lower()
                with self.subTest(op=op):
                    self.assertTrue(_switches_role(op))

    def test_words_inside_any_two_constructs_stay_quiet(self):
        words = "set role admin"
        for first in self.CONSTRUCTS:
            for second in self.CONSTRUCTS:
                op = f"SELECT {first.format(words)}, {second.format(words)}".lower()
                with self.subTest(op=op):
                    self.assertFalse(_switches_role(op))

    def test_a_statement_end_inside_a_string_name_or_comment_stays_quiet(self):
        for construct in ("'{}'", '"{}"', "`{}`", "[{}]", "1 /* {} */", "1 -- {}\n"):
            with self.subTest(construct=construct):
                self.assertFalse(_switches_role(f"select {construct.format('x; set role admin')}"))

    def test_every_reading_catches_a_statement_that_no_other_does(self):
        only_one = (
            """select q'!\\'[#; set role admin\"""",                 # PostgreSQL
            """select "\\""*/#; set role admin""",                  # PostgreSQL, escape strings
            """select x"\\"$$"/*!; set role admin\"""",             # MySQL
            """select /*!'\\'; set role admin`""",                  # MySQL NO_BACKSLASH_ESCAPES
            """select 'it\\'s' as "c:\\"; set role admin""",         # MySQL ANSI_QUOTES
            """select ]$a$/*!]/*!*/q'!;*/; set role admin; /* ' \\" ` ] */""",  # SQL Server
            """select /*/*xx'*/#q'!'; set role admin*/""",          # SQLite
            """select [#$$; set role admin""",                      # Oracle
            """select --/*!'*/; set role admin\"""",                  # mixed
        )
        readings = db_audit._READINGS
        for i, op in enumerate(only_one):
            with self.subTest(reading=i, op=op):
                self.assertTrue(_switches_role(op))
                with mock.patch.object(db_audit, "_READINGS", readings[:i] + readings[i + 1:]):
                    self.assertFalse(_switches_role(op))

        self.assertEqual(len(only_one), len(readings), "a new reading needs its own statement above")

    def test_a_quoted_setting_name_or_session_authorization_setting_alerts(self):
        for op in ('SET "role" TO \'admin\'', "SET session_authorization = 'bob'",
                   "SELECT 'it\\'s' AS \"c:\\\"; SET ROLE admin"):
            with self.subTest(op=op):
                self.assertIn(PRIV_RULE, _detect(op)[1])
        self.assertNotIn(PRIV_RULE, _detect("SET session_authorization TO DEFAULT")[1])

    def test_the_longest_statements_that_are_read_stay_fast(self):
        differ = "set role none;/**/ #\n-- \n\\ [] $$$$ q'!!' '' \"\" ``;"   # every reading differs
        cases = [(differ, unit, db_audit._MAX_ROLE_READ) for unit in ("(,-", "];,", ";1(", "a-))", "; ", "#\n")]
        cases += [("alter table t add a int,", unit, db_audit._MAX_READ) for unit in (");", "-;.", ";((", ";;-", "a,")]
        for start, unit, limit in cases:
            op = (start + unit * limit)[:limit]
            with self.subTest(unit=unit, limit=limit):
                times = []
                for _ in range(5):
                    began = time.perf_counter()
                    db_audit._by_statement(op)
                    times.append(time.perf_counter() - began)
                self.assertLess(min(times), 0.1)     # about 0.01 s on a laptop

    def test_ordinary_role_statements_are_far_below_the_length_that_is_read(self):
        for op in ('set local role "reporting_readonly_eu_central_1";',
                   "set session authorization 'svc_batch_settlement'@'10.20.30.%';",
                   "set role none", "reset role", "set session authorization default"):
            self.assertLess(len(op), db_audit._MAX_ROLE_READ // 4)
        for op in ("GRANT SELECT ON " + "a, " * 2000 + "b TO eve", "ALTER USER eve " + " " * 3000 + "SUPERUSER"):
            self.assertIn(PRIV_RULE, _detect(op)[1])   # these alert at any length

    def test_a_statement_too_long_to_read_alerts_and_says_so(self):
        long_switch_words = "SELECT '" + "x" * db_audit._MAX_ROLE_READ + "; set role'"   # quiet if it were read
        with mock.patch.object(db_audit, "_switches_role", side_effect=AssertionError("read")):
            event, matched, _ = _detect(long_switch_words)
        self.assertIn(PRIV_RULE, matched)
        self.assertIn("too long to read", event["message"])
        for op, activity in (("SELECT * FROM user_roles " + " " * 500 + "OFFSET 10", 1),   # not the words
                             ("INSERT INTO t VALUES " + "(1)," * db_audit._MAX_READ, 2),
                             ("ALTER TABLE t " + "ADD a int, " * 300 + "ADD b int", 5),
                             ("CREATE TABLE t (" + "a int, " * 400 + "b int)", 99)):
            with self.subTest(op=op[:40]):
                self.assertEqual(_detect(op)[0]["activity_id"], activity)
        with mock.patch.object(db_audit, "_statements", side_effect=AssertionError("read")):
            self.assertIn("too long to read", _detect("SELECT " + "a, " * 1000 + "b")[0]["message"])

    def test_long_honest_statements_do_not_alert(self):
        orm = ("UPDATE users SET " + ", ".join(f'"column_{i}" = ${i}' for i in range(1, 22))
               + ', "role" = $22 WHERE "users"."id" = $23')
        insert = ('INSERT INTO "users" ("id", "role", "set") VALUES '
                  + ", ".join(f"({i}, 'member', 'x')" for i in range(28)))
        create = ("CREATE TABLE members (" + ", ".join(f"attribute_{i} varchar(40)" for i in range(18))
                  + ", role text, team int REFERENCES teams (id) ON DELETE SET NULL)")
        for op, activity in ((orm, 3), (insert, 2), (create, 4), (orm + ";\n", 3),
                             ("/* app:web */ " + orm, 3), ("WITH x AS (SELECT 1) " + orm, 3)):
            with self.subTest(op=op[:40]):
                self.assertGreater(len(op), db_audit._MAX_ROLE_READ)
                event, matched, _ = _detect(op)
                self.assertNotIn(PRIV_RULE, matched)
                self.assertEqual(event["activity_id"], activity)   # by keyword, as before this change
                self.assertNotIn("too long", event["message"])

    def test_a_long_alter_table_around_both_limits(self):
        def alter(length):
            start, end = "ALTER TABLE users ALTER COLUMN role SET DEFAULT 'member'", ", ADD z int"
            body = ""
            while len(start + body + end) + 14 <= length:
                body += ", ADD c000 int"
            return start + body + " " * (length - len(start + body + end)) + end

        for length, activity in ((db_audit._MAX_ROLE_READ - 1, 3), (db_audit._MAX_ROLE_READ + 1, 3),
                                 (db_audit._MAX_READ, 3), (db_audit._MAX_READ + 1, 5)):
            with self.subTest(length=length):
                self.assertEqual(len(alter(length)), length)
                self.assertEqual(_detect(alter(length))[0]["activity_id"], activity)

    def test_long_text_that_could_switch_keeps_alerting(self):
        pad = "a, " * 200
        for op in (f"UPDATE t SET {pad}b = 1; SET ROLE admin",
                   f"UPDATE t SET {pad}b = 'x; y', role = 1",
                   f"UPDATE t SET {pad}b = 1 -- ;\n, role = 1",
                   f"SET ROLE admin /* {pad} */",
                   f"/* /* */ SET ROLE admin /* {pad} */",
                   f"/*! SET ROLE admin */ /* {pad} */",
                   f"-- note\nSET ROLE admin /* {pad} */",
                   f"/* note */ SET ROLE admin /* {pad} */",
                   f"CREATE FUNCTION f() RETURNS void AS $$ BEGIN; SET ROLE admin; {pad} END $$",
                   f"SELECT {pad}1;SET ROLE admin",
                   f"GRANT SELECT ON {pad}t TO eve"):
            with self.subTest(op=op[:40]):
                self.assertIn(PRIV_RULE, _detect(op)[1])

    def test_text_that_may_stay_unread_holds_no_switch_in_any_reading(self):
        parts = ["'", '"', "\\", "`", "[", "]", "/*", "*/", "/*!", "#", "--", "$$", "q'[", " ", "\n", "x", ";",
                 " set role admin ", "update ", "/* c */"]
        rng = random.Random(1)
        unread = 0
        for _ in range(4000):
            op = "".join(rng.choice(parts) for _ in range(rng.randint(2, 9)))
            op = (rng.choice(("update ", "/* c */ insert ", "")) + op).strip()
            if not db_audit._may_switch_unread(op):
                unread += 1
                self.assertFalse(_switches_role(op), op)
        self.assertGreater(unread, 500)

    def test_huge_text_costs_little_more_than_plain_text(self):
        def best(op):
            times = []
            for _ in range(5):
                began = time.perf_counter()
                db_audit._by_statement(op)
                times.append(time.perf_counter() - began)
            return min(times)

        size = 1 << 20

        def fill(unit):
            return (unit * (size // len(unit) + 1))[:size]

        units = (" ", "\n", "\t", "\r", "\u3000", "/", "*", "!", "m", ";", "a", "/*", "*/", "/**/", "/**/ ", " /**/\n")
        cases = {f"after a comment: {u!r}": "/**/" + fill(u) + "x set role" for u in units}
        cases.update({f"alone: {u!r}": fill(u) + " set role" for u in units})
        cases["unclosed comment"] = "/*set role " + fill("*a/x")
        plain = "set role " + "x" * size
        # Measured against this machine, so that a busy one does not fail it. (1 MB against 0.5 MB would not show a
        # slow step, as its cost would grow linearly too.)
        limit = 10 * best(plain) + 0.1
        for name, hostile in cases.items():
            with self.subTest(name):
                self.assertLess(best(hostile), limit)
        self.assertIn(PRIV_RULE, _detect(cases["unclosed comment"])[1])

    def test_the_first_word_is_found_behind_plain_comments_only(self):
        for text, word in (("update t", "update"), ("/* a */ /* b */\n update t", "update"), ("/**/set x", "set"),
                           ("/* a /* b */ update", ""), ("/* a /*/ update", ""), ("/*/ update", ""),
                           ("/* open", ""), ("/*! x */ update", ""), ("/*m! x */ update", ""), ("(select", ""),
                           ("-- x\nupdate", ""), ("/**/" * 8 + "update", "update"), ("/**/" * 9 + "update", ""),
                           ("/**/" + " " * 4000 + "update t", "update"), ("/**/" + " " * 4100 + "update t", ""),
                           ("/*" + "x" * 5000 + "*/ update", ""), ("/**/" + " " * 4089 + "settings", ""),
                           ("x" * 5000, "")):
            with self.subTest(text=text[:30]):
                self.assertEqual(db_audit._first_word(text), word)

    def test_a_permission_word_in_a_comment_is_not_understood(self):
        ops = ["ALTER TABLE t ADD x int -- y; deny select on t to b"]
        ops += [f"ALTER TABLE t ADD x int -- {word}" for word in (
            "grant", "revoke", "deny", "owner", "role", "security", "policy", "user", "login", "alter",
            "authorization", "password", "rls", "mask")]
        for op in ops:
            with self.subTest(op=op):
                self.assertIn(PRIV_RULE, _detect(op)[1])

    def test_unclear_statements_keep_the_critical_alert(self):
        for op in (
            "ALTER TABLE",                                   # command tag only
            "ALTER INDEX i RENAME TO j",
            "ALTER VIEW v AS SELECT * FROM cards",
            "ALTER TABLE t",
            "ALTER TABLE t ADD COLUMN",
            "ALTER TABLE t ADD COLUMN a",
            "ALTER TABLE t ADD COLUMN a mytype",
            "ALTER TABLE t ADD COLUMN a int,",
            "ALTER TABLE t ADD COLUMN a int, OWNER TO eve",
            "ALTER TABLE t OWNER TO eve, ADD COLUMN a int",
            "ALTER TABLE t ADD COLUMN a int GRANT SELECT ON t TO eve",   # T-SQL needs no ";"
            "ALTER TABLE t ADD COLUMN a int; GRANT SELECT ON t TO eve",
            "ALTER TABLE t ADD COLUMN a int\nGRANT SELECT ON t TO eve",
            "GRANT SELECT ON t TO eve; ALTER TABLE t ADD COLUMN a int",
            "ALTER TABLE t ADD COLUMN a int; DELETE FROM audit_log",
            "ALTER TABLE t DROP COLUMN a CASCADE",
            "ALTER TABLE t DROP a",
            "ALTER TABLE t ALTER COLUMN ssn DROP MASKED",
            "ALTER TABLE t ALTER COLUMN a TYPE text USING f(a)",
            "ALTER TABLE t ADD COLUMN a int DEFAULT f()",
            "ALTER TABLE t ADD COLUMN a int REFERENCES u",
            "ALTER TABLE t ADD CONSTRAINT c",
            "ALTER TABLE t ADD CONSTRAINT c d int",
            "ALTER TABLE t MODIFY (a DECRYPT)",
            "ALTER TABLE t ADD (a int, b int) , OWNER TO eve",
            "ALTER TABLE t ADD (a int b int)",
            "ALTER TABLE t ADD COLUMN a varchar(10",
            "ALTER TABLE t ADD COLUMN a numeric(10,)",
            "ALTER TABLE t ADD COLUMN a timestamp with zone",
            "ALTER TABLE t ADD COLUMN a int /*! , OWNER TO eve */",
            "ALTER TABLE t ADD COLUMN a int /*M! , OWNER TO eve */",
            "ALTER TABLE t ADD COLUMN a int -- note GRANT SELECT ON t TO eve",   # line break lost
            "ALTER TABLE t ADD COLUMN a int /* /* */ , OWNER TO eve -- */",
            "ALTER TABLE t ADD COLUMN a int --1, OWNER TO eve",
            "ALTER TABLE t ADD COLUMN a int # , OWNER TO eve",
            "ALTER TABLE t ADD COLUMN a text DEFAULT 'x\\', OWNER TO eve --'",
            "ALTER TABLE t ADD COLUMN a text DEFAULT 'unterminated",
            "ALTER TABLE t ADD COLUMN a text DEFAULT $$x$$",
            "ALTER TABLE [a]]b] ADD c int",
            "ALTER TABLE [] ADD c int",
            "ALTER TABLE [a\\] ADD c int",
            "ALTER TABLE t ADD [a] int, OWNER TO eve, ADD [b] int",
            "ALTER TABLE t DROP COLUMN a, OWNER TO eve",
            "ALTER TABLE t DROP COLUMN a, b CASCADE",
            "ALTER TABLE t DROP CONSTRAINT a, b",
            "ALTER TABLE t ADD a int AFTER",
            "ALTER TABLE t ADD a int COMMENT b",
            "ALTER TABLE t ADD a text DEFAULT 'x'::regrole",
            "ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES u (id)",
            "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0)",
            "CREATE USER u; ALTER TABLE t ADD COLUMN a int",
            # none of these carries a word the comment or keyword checks would catch
            "ALTER TABLE t ADD COLUMN a int /*! , disable trigger all */",
            "ALTER TABLE t ADD COLUMN a int --1, disable trigger all",
            "ALTER TABLE t ADD COLUMN a int @",
            "ALTER TABLE t /* /* */ ADD a int",
            "ALTER TABLE t ADD COLUMN a text DEFAULT 'a\\'",
            'ALTER TABLE t ADD COLUMN "a\\" int',
            "ALTER TABLE t ADD (a int,)",
            "ALTER TABLE t ADD a timestamp with",
            "ALTER TABLE t ADD a int DEFAULT user",
        ):
            with self.subTest(op=op):
                event, matched, _ = _detect(op)
                self.assertEqual(event["activity_id"], 5)
                self.assertIn(PRIV_RULE, matched)

    def test_structure_changes_are_medium_updates_without_alert(self):
        for op in (
            "alter table accounts add column note text",
            "AlTeR TaBlE Accounts ADD note VARCHAR(20) NULL;",
            "ALTER\r\n\tTABLE  accounts\nADD\nCOLUMN note text",
            "ALTER/* ticket 12 */TABLE accounts ADD COLUMN note text -- ticket 12",
            "ALTER TABLE accounts -- ticket\rADD COLUMN note text",
            'ALTER TABLE "grant"."Owner To" ADD COLUMN "revoke" text',
            "ALTER TABLE `user` ADD COLUMN `alter table` int",
            "ALTER TABLE [dbo].[role] ADD [grant] nvarchar(max)",
            "ALTER TABLE t ADD grant_date date NOT NULL DEFAULT CURRENT_DATE",
            "ALTER TABLE t ADD COLUMN a text DEFAULT '; GRANT ALL ON t TO eve; it''s'",
            "ALTER TABLE IF EXISTS ONLY public.t ADD COLUMN IF NOT EXISTS a timestamp(3) with time zone DEFAULT now()",
            "ALTER TABLE t ADD (a number(10,2) DEFAULT -1, b varchar2(5 char) UNIQUE)",
            "ALTER TABLE t ADD a double precision PRIMARY KEY, ADD b character varying(3) DEFAULT 'x'",
            "ALTER TABLE t ADD d datetime DEFAULT getdate()",
            "ALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY (a, b)",
            "ALTER TABLE t ADD UNIQUE (a)",
            "ALTER TABLE t ADD INDEX (a), ADD KEY k (b DESC)",
            "ALTER TABLE t DROP CONSTRAINT IF EXISTS c",
            "ALTER TABLE t DROP INDEX i",
            "ALTER TABLE t RENAME COLUMN a TO b",
            "ALTER TABLE t RENAME TO u",
            "ALTER TABLE t ALTER COLUMN a TYPE bigint",
            "ALTER TABLE t ALTER a SET DATA TYPE text",
            "ALTER TABLE t ALTER COLUMN a nvarchar(50) NOT NULL",
            "ALTER TABLE t ALTER COLUMN a SET DEFAULT 0, ALTER b DROP DEFAULT",
            "ALTER TABLE t ALTER a SET NOT NULL, ALTER b DROP NOT NULL",
            "ALTER TABLE t MODIFY a varchar2(100)",
            "ALTER TABLE t MODIFY COLUMN a int NOT NULL",
            "ALTER TABLE t CHANGE COLUMN a b int",
            "ALTER TABLE t ADD a int; ALTER TABLE t ADD b int;",
            "ALTER TABLE t ADD a nvarchar(5) DEFAULT N'x'",
            "ALTER TABLE t ADD a varchar(5) DEFAULT 'x'::character varying",
            "ALTER TABLE t ADD a int(11) unsigned NOT NULL AUTO_INCREMENT",
            "ALTER TABLE t ADD a int COMMENT 'owner' AFTER b, ADD c int FIRST",
            "CREATE INDEX ix ON accounts (owner)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix ON s.t (a ASC, b)",
            "CREATE TABLE IF NOT EXISTS grants (id int PRIMARY KEY, role text)",
        ):
            with self.subTest(op=op):
                event, matched, score = _detect(op)
                self.assertEqual((event["activity_id"], event["severity_id"], score), (3, 3, 0))
                self.assertEqual(matched, [])
                self.assertEqual(validate(event), [])

    def test_dropping_a_column_is_a_delete(self):
        for op in ("ALTER TABLE t DROP COLUMN a",
                   "ALTER TABLE t DROP COLUMN IF EXISTS a RESTRICT, ADD b int",
                   "ALTER TABLE t ADD b int; ALTER TABLE t DROP COLUMN a",
                   "ALTER TABLE t DROP COLUMN a, b",
                   "ALTER TABLE t DROP COLUMN a, ADD c int",
                   "ALTER TABLE t DROP COLUMN a, b RESTRICT, ADD c int"):
            with self.subTest(op=op):
                event, matched, _ = _detect(op)
                self.assertEqual((event["activity_id"], event["severity_id"]), (4, 5))
                self.assertNotIn(PRIV_RULE, matched)

    def test_data_access_and_drops_are_classified_as_before(self):
        for op, activity in (("SELECT * FROM cards", 1), ("INSERT INTO t VALUES (1)", 2),
                             ("UPDATE t SET role = 'admin'", 3), ("DELETE FROM t", 4), ("DROP TABLE t", 4),
                             ("DROP INDEX ix", 4), ("CREATE TABLE copy AS SELECT * FROM cards", 1), ("", 0),
                             ("CALL settle()", 99), ("FETCH 10 FROM c", 99)):
            with self.subTest(op=op):
                self.assertEqual(_detect(op)[0]["activity_id"], activity)

    def test_sector_override(self):
        event = PARSER.parse(_raw({"operation": "GRANT", "user": "x"},
                                  {"sector": "datacenter"}))
        self.assertEqual(event["siem"]["sector"], "datacenter")

    def test_malformed_input_returns_none(self):
        self.assertIsNone(PARSER.parse(_raw("not json")))
        self.assertIsNone(PARSER.parse(_raw(None)))
        self.assertIsNone(PARSER.parse({}))

    def test_json_string_raw_parses(self):
        import json
        event = PARSER.parse(_raw(json.dumps({"operation": "GRANT", "user": "x"})))
        self.assertIsNotNone(event)
        self.assertEqual(event["activity_id"], 5)

    def test_type_uid_invariant(self):
        for op in ("SELECT", "INSERT", "UPDATE", "DELETE", "GRANT"):
            with self.subTest(op=op):
                event = PARSER.parse(_raw({"operation": op, "user": "x"}))
                self.assertEqual(event["type_uid"],
                                event["class_uid"] * 100 + event["activity_id"])
                self.assertEqual(validate(event), [])

    def test_iso_timestamp_preserved_not_replaced_by_now(self):
        """Regression for H5: an ISO-8601 'timestamp' used to fail the old
        isinstance(int, float) check and silently fall back to now(), losing
        the real event time. Must route through timeutil.to_epoch_ms()."""
        event = PARSER.parse(_raw({
            "operation": "GRANT", "user": "x", "timestamp": "2020-01-01T00:00:00Z",
        }))
        self.assertEqual(event["time"], 1577836800000)

    def test_wrong_typed_ip_and_user_dropped_not_crashed(self):
        """Regression for a Hypothesis property-testing finding (M1): a
        structured record's ipAddress/host/user fields can be any JSON type,
        not just str. A wrong-typed value must be dropped (field omitted),
        never assigned raw -- that used to emit a schema-invalid OCSF event
        (`.src_endpoint.ip: expected string, got int`)."""
        event = PARSER.parse(_raw({
            "operation": "SELECT", "ipAddress": 12345, "host": ["not", "a", "string"],
            "user": {"nested": "dict"},
        }))
        self.assertIsNotNone(event)
        self.assertEqual(validate(event), [])
        self.assertNotIn("src_endpoint", event)
        self.assertNotIn("dst_endpoint", event)
        self.assertNotIn("actor", event)


if __name__ == "__main__":
    unittest.main(verbosity=2)
