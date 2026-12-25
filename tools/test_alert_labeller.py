"""Contract tests for tools/alert_labeller.py + eval/real/grade.py (WP-2.2).

The WP-2.2 lane: export alerts with contributing events for review, record
tp/fp/unknown verdicts to a local (git-ignored) labels file, scrub before
anything is shared, and refuse to publish unscrubbed data. The grader
computes per-rule precision from the labels + review with an explicit
"single-site, owner-labelled" marker. All fixtures are synthetic; nothing
touches the bus, Redis or OpenSearch.

Output-path guard tests need git-ignored scratch dirs, so they live under
eval/real/out/ (ignored) and are removed afterwards.

Run: python tools/test_alert_labeller.py
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "eval" / "real"))

import alert_labeller as lab  # noqa: E402
import label_words  # noqa: E402
import grade as real_grade  # noqa: E402

FAILS: list[str] = []
# Per process (gitignored like the rest of eval/real/out/): a fixed name let two gate runs in one checkout rmtree each
# other's files.
SCRATCH = lab.REAL / "out" / f"_test_scratch_{os.getpid()}"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def alert(aid: str, rule: str, event_ids: list[str], trigger: str | None = None,
          src: str = "203.0.113.9") -> dict:
    return {"alert_id": aid, "rule_id": rule, "rule_title": rule,
            "level": "high", "score": 0.9, "time": 1_670_000_000_000,
            "event_ids": event_ids, "trigger_event_id": trigger,
            "src_endpoint": {"ip": src}}


def event(eid: str, ip: str = "203.0.113.9", user: str = "jdoe") -> dict:
    return {"siem": {"ingest_id": eid, "source_type": "windows_eventlog"},
            "src_endpoint": {"ip": ip}, "actor": {"user": {"name": user}},
            "message": f"event {eid}"}


def scratch() -> Path:
    d = SCRATCH / f"t{len(list(SCRATCH.glob('t*'))) if SCRATCH.exists() else 0}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def run(fn, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


class _EveryWordRead(label_words.WordCheck):
    """For the tests of the other refusals: here somebody has answered for every word (tools/test_label_words.py)."""

    def apply(self, files):
        return files


def publish(src: Path, dst: Path) -> int:
    return lab.publish_dir(src, dst, _EveryWordRead(label_words.Answers(), lab._OURS_RE))


def answered(src: Path, path: Path) -> str:
    """An answer file in which every unknown word of ``src`` is accepted."""
    check_ = lab.new_word_check(path)
    for word in check_.unanswered(lab.read_scrubbed(src)):
        check_.answers.add(word, "accept")
    return str(path)


def jl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def test_export_join_and_omitted():
    alerts = [alert("a1", "r1", ["e2", "e1", "e-missing"], trigger="e1"),
              alert("a2", "r2", ["e1"])]
    events = [event("e1"), event("e2")]
    out = lab.export_alerts(alerts, events)
    check(len(out) == 2, f"2 records expected, got {len(out)}")
    a1 = out[0]
    check([e["siem"]["ingest_id"] for e in a1["contributing_events"]] == ["e1", "e2"],
          f"contributing event order wrong: {a1['contributing_events']}")
    check(a1["missing_event_ids"] == ["e-missing"], "missing_event_ids wrong")
    check(a1["event_ids_total"] == 3 and a1["event_ids_omitted"] == 0, "totals wrong")
    check([e["siem"]["ingest_id"] for e in out[1]["contributing_events"]] == ["e1"], "a2 join")
    # finding 6: make_alert's cap marker must reach the record and the CLI output
    capped = alert("a3", "r1", ["e1"])
    capped["event_ids_omitted"] = 40
    rec = lab.export_alerts([capped], events)[0]
    check(rec["event_ids_omitted"] == 40 and rec["event_ids_total"] == 41,
          f"event_ids_omitted lost: {rec}")
    d = scratch()
    (d / "a.ndjson").write_text(json.dumps(capped) + "\n", encoding="utf-8")
    (d / "e.ndjson").write_text(json.dumps(event("e1")) + "\n", encoding="utf-8")
    rc, so, _ = run(lab.main, ["export", "--alerts", str(d / "a.ndjson"),
                               "--events", str(d / "e.ndjson"), "--out", str(d / "rev")])
    check(rc == 0 and "TRUNCATED" in so and "40" in so, f"truncation not rendered: {so!r}")


def test_write_review_header_and_readback():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        target = lab.write_review(d / "review",
                                  [alert("a1", "r1", ["e1"], trigger="e1")],
                                  Path("alerts.ndjson"), Path("events.ndjson"))
        header = json.loads(target.read_text(encoding="utf-8").splitlines()[0])
        check(header.get("kind") == "review-export" and "alerts_digest" in header,
              f"review header wrong: {header}")
        back = lab.read_review_file(target)
        check(len(back) == 1 and back[0]["alert_id"] == "a1", "readback failed")


def test_label_append_duplicate_and_verdicts():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "labels.jsonl"
        check(lab.label_append(p, "a1", "fp", note="benign scanner") == 0, "first label")
        check(lab.label_append(p, "a1", "tp") == 1, "duplicate without --override must return 1")
        check(lab.label_append(p, "a1", "tp", override=True) == 0, "--override must succeed")
        try:
            lab.label_append(p, "a2", "maybe")
            check(False, "invalid verdict must raise")
        except ValueError:
            pass
        lines = jl(p)
        check(len(lines) == 1 and lines[0]["verdict"] == "tp", f"override must replace, got {lines}")


def test_label_corrupt_line_refuses_and_preserves():
    # finding 1: a malformed line used to wipe every label and bypass the dup guard
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "labels.jsonl"
        lab.label_append(p, "a1", "fp")
        lab.label_append(p, "a2", "tp")
        p.write_text(p.read_text(encoding="utf-8") + "{garbage\n", encoding="utf-8")
        before = p.read_bytes()
        for aid, ov in (("a1", False), ("a3", False), ("a1", True)):
            try:
                lab.label_append(p, aid, "tp", override=ov)
                check(False, f"corrupt labels file must refuse ({aid}, override={ov})")
            except ValueError as exc:
                check("malformed" in str(exc), f"unclear refusal: {exc}")
        check(p.read_bytes() == before, "corrupt labels file was modified")
        check(not (Path(d) / "labels.jsonl.tmp").exists(), "temp file left behind")
        rc, _, err = run(lab.main, ["label", "--jsonl", str(p), "--alert-id", "a9",
                                    "--verdict", "fp"])
        check(rc == 2, f"CLI must exit 2 on corrupt/unguarded path, got {rc}")
    # CLI exit 2 on corrupt file inside an ignored dir (so the failure is the parse, not the guard)
    p2 = scratch() / "labels.jsonl"
    p2.write_text('{"alert_id": "a1", "verdict": "fp"}\n{bad\n', encoding="utf-8")
    before = p2.read_bytes()
    rc, _, err = run(lab.main, ["label", "--jsonl", str(p2), "--alert-id", "a1",
                                "--verdict", "tp", "--override"])
    check(rc == 2 and "malformed" in err and p2.read_bytes() == before,
          f"CLI corrupt-line: rc={rc} err={err!r}")


def test_scrub_recurses_all_leaves():
    # finding 2: username + hostname, NO ip, nested in contributing_events
    ev = {"siem": {"ingest_id": "e1"}, "actor": {"user": {"name": "jdoe", "domain": "ACMECORP"}},
          "device": {"hostname": "fileserver9", "labels": ["jdoe-laptop"]},
          "message": "Failed password for jdoe on fileserver9 from ACMECORP",
          "unmapped": {"deep": {"er": {"note": "contact jdoe@acme.example"}}}}
    rec = {"alert_id": "ssh.brute:198.51.100.7:123", "rule_id": "linux.ssh.bruteforce",
           "rule_title": "SSH brute force", "level": "high", "score": 0.9, "time": 1,
           "src_endpoint": {"ip": "198.51.100.7"}, "contributing_events": [ev],
           "missing_event_ids": [], "event_ids_omitted": 3, "event_ids_total": 4}
    s = lab.Scrubber(b"k1")
    out = s.scrub_doc(rec)
    dump = json.dumps(out)
    for secret in ("jdoe", "fileserver9", "ACMECORP", "acme.example", "198.51.100.7"):
        check(secret not in dump, f"{secret!r} survived scrubbing: {dump}")
    check(out["rule_id"] == "linux.ssh.bruteforce" and out["event_ids_omitted"] == 3,
          "public rule facts must stay readable")
    check(out["alert_id"].startswith("alert-"), "alert_id embeds ip/user: must be pseudonymised")
    check(not lab.find_private(lab._stamp(out)), f"rescan flags clean output: {lab.find_private(out)}")
    # same record in two runs/keys
    check(lab.Scrubber(b"k1").scrub_doc(rec) == out, "same secret must be deterministic")
    check(lab.Scrubber(b"k2").scrub_doc(rec) != out, "different secret must differ")


def test_pseudonyms_keyed_not_dictionary_reversible():
    # finding 4: unsalted sha256(value)[:8] is reversible by dictionary
    import hashlib
    s = lab.Scrubber(b"owner-secret")
    pseudo = s.name("user", "jdoe")
    check(pseudo != "user-" + hashlib.sha256(b"jdoe").hexdigest()[:8], "pseudonym is unsalted sha256")
    check(lab.Scrubber(b"other").name("user", "jdoe") != pseudo, "name pseudonym ignores the secret")
    doc = {"alert_id": "a", "actor": {"user": {"name": "jdoe"}}}
    check(b"owner-secret".decode() not in json.dumps(s.scrub_doc(doc)), "secret leaked into output")
    r = lab.Scrubber()  # default: random per run, never stored
    check(r.name("user", "jdoe") != lab.Scrubber().name("user", "jdoe"), "default secret not random")


def test_ip_pseudonyms_consistent_and_collision_free():
    # finding 5: one map per run; no sharing past 16 distinct IPs
    s = lab.Scrubber(b"k")
    ips = [f"10.1.{i // 250}.{i % 250 + 1}" for i in range(600)]
    mapped = [s.text(ip) for ip in ips]
    check(len(set(mapped)) == 600, "two real IPs share a pseudonym")
    check(s.text("x 10.1.0.1 y") == "x " + mapped[0] + " y", "IP pseudonym not stable across calls")
    check(all(lab._text_hits(m) == [] for m in mapped), "pseudonyms must pass the publish rescan")


def test_scrub_file_multiline_labels_and_note():
    # finding 3 + 7: JSONL per line; label note dropped; every line stamped
    d = scratch()
    rev = d / "review"
    rev.mkdir()
    recs = [{"deck": "fengarde-labeller-v1", "kind": "review-export", "alerts_source": "corp-dc01.ndjson",
             "events_source": "e.ndjson", "alerts_digest": "abc"},
            {"alert_id": "r:10.0.0.5:1", "rule_id": "r", "contributing_events": [event("e1", user="bob")]},
            {"alert_id": "r:10.0.0.6:1", "rule_id": "r", "contributing_events": [event("e2", user="bob")]}]
    (rev / "alerts.jsonl").write_text("".join(json.dumps(x) + "\n" for x in recs), encoding="utf-8")
    labels = d / "labels.jsonl"
    labels.write_text(json.dumps({"alert_id": "r:10.0.0.5:1", "verdict": "fp",
                                  "note": "it is bob at 10.0.0.5 on dc01.corp.example"}) + "\n"
                      + json.dumps({"alert_id": "r:10.0.0.6:1", "verdict": "tp", "note": ""}) + "\n",
                      encoding="utf-8")
    out = d / "scrubbed"
    rc, so, err = run(lab.main, ["scrub", "--dir", str(rev), "--labels", str(labels), "--out", str(out)])
    check(rc == 0, f"multi-line scrub with --labels failed: rc={rc} {err!r}")
    sr, sl = jl(out / "alerts.jsonl"), jl(out / "labels.jsonl")
    check(len(sr) == 3 and len(sl) == 2, f"line counts wrong: {len(sr)} {len(sl)}")
    check(all(x.get("scrubbed") is True and lab.is_scrubbed(x) for x in sr + sl), "every line must be stamped")
    check(all(set(x) <= {"alert_id", "verdict", "scrubbed", "scrub_digest"} for x in sl),
          f"label note/extra fields must be dropped: {sl}")
    check("alerts_source" not in sr[0], "provenance filename must be dropped")
    blob = (out / "alerts.jsonl").read_text(encoding="utf-8") + (out / "labels.jsonl").read_text(encoding="utf-8")
    check("bob" not in blob and "10.0.0.5" not in blob and "corp" not in blob, f"leak: {blob}")
    check({x["alert_id"] for x in sr[1:]} == {x["alert_id"] for x in sl},
          "review and labels must pseudonymise alert_id identically in one run")
    # malformed line must fail loudly, not be copied raw
    (rev / "alerts.jsonl").write_text(json.dumps(recs[1]) + "\n{broken\n", encoding="utf-8")
    rc, _, err = run(lab.main, ["scrub", "--dir", str(rev), "--out", str(d / "bad")])
    check(rc == 2 and not (d / "bad" / "alerts.jsonl").exists(), f"broken line must fail: rc={rc}")


def stamped_dir(d: Path, recs: list[dict]) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "alerts.jsonl").write_text("".join(json.dumps(lab._stamp(r)) + "\n" for r in recs),
                                    encoding="utf-8")
    return d


def test_publish_gate():
    d = scratch()
    clean = lab.Scrubber(b"k").scrub_doc({"alert_id": "a1", "rule_id": "r1",
                                           "contributing_events": [event("e1")]})
    good = stamped_dir(d / "good", [clean])
    dst = d / "pub"
    check(publish(good, dst) == 1 and (dst / "alerts.jsonl").exists(), "clean must publish")
    raw = d / "raw"
    raw.mkdir()
    (raw / "alerts.jsonl").write_text(json.dumps(alert("a1", "r1", ["e1"])) + "\n", encoding="utf-8")
    for label, srcdir in (("unstamped", raw),
                          ("self-declared stamp w/ live ip", stamped_dir(d / "f1", [alert("a1", "r1", [])])),
                          ("stamped note with host", stamped_dir(d / "f2", [{"alert_id": "alert-0123456789ab", "verdict": "fp",
                                                                            "note": "dc01.corp.example"}])),
                          ("stamped user", stamped_dir(d / "f3", [{"alert_id": "alert-0123456789ab",
                                                                   "actor": {"user": {"name": "jdoe"}}}])),
                          ("stamped free-text user=", stamped_dir(d / "f4", [{"alert_id": "alert-0123456789ab",
                                                                              "message": "login user=jdoe"}]))):
        try:
            publish(srcdir, d / "dst_x")
            check(False, f"publish must REFUSE: {label}")
        except ValueError as exc:
            check("refuses to publish" in str(exc), f"{label}: refusal message not explicit: {exc}")
            check("jdoe" not in str(exc) and "corp.example" not in str(exc) and "203.0.113" not in str(exc),
                  f"{label}: refusal echoes the private value: {exc}")
    # forged digest
    bad = stamped_dir(d / "tamper", [clean])
    rec = jl(bad / "alerts.jsonl")[0]
    rec["rule_id"] = "other"
    (bad / "alerts.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    try:
        publish(bad, d / "dst_t")
        check(False, "tampered digest must refuse")
    except ValueError:
        pass
    # all-or-nothing: a bad second file must not leave a partial copy
    mix = stamped_dir(d / "mix", [clean])
    (mix / "z.jsonl").write_text(json.dumps(alert("a1", "r1", [])) + "\n", encoding="utf-8")
    try:
        publish(mix, d / "dst_m")
        check(False, "mixed dir must refuse")
    except ValueError:
        check(not (d / "dst_m").exists(), "partial publish happened")


def test_scrub_profile_path_user_with_spaces():
    """S8: a profile-path user name with spaces is scrubbed whole, not cut at the first
    space (B7 found "Mel" replaced and "Dylan Djomou" left in the path)."""
    doc = {"alert_id": "a1", "rule_id": "r1", "contributing_events": [{"message": (
        "ran C:\\Users\\Ann Marie Smith\\AppData\\x.exe and /home/jo anna/.ssh/k "
        "and C:/Users/Bob Lee/y.txt dir=\"C:\\Users\\Eve Ray\" end C:\\Users\\Zed Quinn")}]}
    out = lab.Scrubber(b"k").scrub_doc(doc)
    blob = json.dumps(out)
    for needle in ("Ann", "Marie", "Smith", "anna", "jo ", "Bob", "Lee", "Eve", "Ray", "Zed", "Quinn"):
        check(needle not in blob, f"spaced profile name leaked {needle!r}: {blob}")
    msg = out["contributing_events"][0]["message"]
    check("\\AppData\\" in msg and "/.ssh/k" in msg and "C:/Users/user-" in msg, f"path shape lost: {msg}")
    check(lab.find_private(lab._stamp(out)) == [], f"rescan flags clean output: {lab.find_private(out)}")
    again = lab.Scrubber(b"k").scrub_doc(doc)
    check(again == out, "spaced-name scrub must stay deterministic")
    # the rescan gate flags an unscrubbed spaced name
    raw = {"message": "C:\\Users\\Ann Marie Smith\\x"}
    check(any("profile-path" in h for h in lab.find_private(raw)), "gate must flag a spaced profile name")
    # text after a space-free name is kept; public / variable segments stay readable
    mixed_text = ("C:\\Users\\bob ran x; C:\\Users\\All Users\\y; "
                  "C:\\Users\\Default User\\z; C:\\Users\\%USERNAME%\\q")
    mixed = lab.Scrubber(b"k").scrub_doc({"message": mixed_text})
    m2 = mixed["message"]
    check("bob" not in m2 and " ran x" in m2, f"text after a plain name must survive: {m2}")
    check("All Users" in m2 and "Default User" in m2 and "%USERNAME%" in m2, f"public/variable segments must survive: {m2}")


def test_scrub_mac_profile_path_sid():
    sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
    doc = {"alert_id": "a1", "rule_id": "r1", "contributing_events": [{
        "message": "nic aa:bb:cc:dd:ee:ff peer 00-11-22-33-44-55 ran C:\\Users\\bob\\a.ps1 "
                   "and /home/bob/.ssh/k and C:/Users/carol/x.txt as " + sid + " also S-1-5-18",
        "user_sid": sid, "TargetUserSid": sid, "sid": "S-1-5-18", "extra_sid": "S-1-5-32-544"}]}
    s = lab.Scrubber(b"k")
    out = s.scrub_doc(doc)
    blob = json.dumps(out)
    for needle in ("aa:bb:cc:dd:ee:ff", "00-11-22-33-44-55", "bob", "carol", "1111111111", "2222222222",
                   "3333333333"):
        check(needle not in blob, f"scrub leaked {needle!r}: {blob}")
    ev = out["contributing_events"][0]
    check("S-1-5-18" in ev["message"], "well-known SID in text must survive")
    check(ev["sid"] == "S-1-5-18" and ev["extra_sid"] == "S-1-5-32-544", "well-known SID under sid key must survive")
    check(ev["user_sid"] != sid and ev["TargetUserSid"] != sid, "sid-key value must be pseudonymised")
    check("C:\\Users\\user-" in ev["message"] and "/home/user-" in ev["message"], "path shape must be kept")
    check(lab.find_private(lab._stamp(out)) == [], f"rescan flags clean output: {lab.find_private(out)}")
    again = lab.Scrubber(b"k").scrub_doc(doc)
    check(again == out, "scrub must stay deterministic under the same secret")
    same_user = lab.Scrubber(b"k").scrub_doc({"user": "bob", "m": "C:\\Users\\bob\\x"})
    check(same_user["m"].split("\\")[2] == same_user["user"], "path user must reuse the user pseudonym")
    # publish gate refuses each unscrubbed shape, without echoing the value
    d = scratch()
    for i, (label, rec) in enumerate((
            ("mac colon", {"message": "nic aa:bb:cc:dd:ee:ff"}),
            ("mac dash", {"message": "nic 00-11-22-33-44-55"}),
            ("win profile path", {"message": "C:\\Users\\bob\\a.ps1"}),
            ("posix profile path", {"message": "/home/bob/x"}),
            ("sid in text", {"message": "owner " + sid}),
            ("sid key", {"user_sid": sid}),
            ("sid key bare", {"sid": "bobsid"}))):
        srcdir = stamped_dir(d / f"s{i}", [{"alert_id": "alert-0123456789ab", **rec}])
        try:
            publish(srcdir, d / f"dst_s{i}")
            check(False, f"publish must REFUSE: {label}")
        except ValueError as exc:
            check("refuses to publish" in str(exc), f"{label}: refusal not explicit: {exc}")
            check(not any(p in str(exc) for p in ("aa:bb", "00-11", "bob", "1111111111")),
                  f"{label}: refusal echoes the private value: {exc}")
    ok = stamped_dir(d / "ok", [{"alert_id": "alert-0123456789ab", "sid": "S-1-5-18",
                                 "message": "S-1-5-32-544 C:\\Users\\Public\\x C:\\Users\\%USERNAME%\\y"}])
    check(publish(ok, d / "dst_ok") == 1, "well-known SIDs / public profiles must publish")


# (what, text, the parts of the value that must be gone). Every value is made up.
_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
_MAC = "0a:1b:2c:3d:4e:5f"
_V6 = "fe80::a1b2:c3d4:e5f6:7788"
_SHAPES = (
    ("path quoted twice", r"C:\\\\Users\\\\zedbob\\\\x", ("zedbob",)),
    ("path quoted three times", "C:" + "\\" * 8 + "Users" + "\\" * 8 + "zedbob" + "\\" * 8 + "x", ("zedbob",)),
    ("apostrophe in a profile name", r"C:\Users\Sean O'Zedbrien\x", ("Sean", "Zedbrien")),
    ("apostrophe, no separator after", "\"C:\\Users\\Sean O'Zedbrien\"", ("Sean", "Zedbrien")),
    ("comma in a profile name", r"C:\Users\Zedbrien, Sean\x", ("Sean", "Zedbrien")),
    ("semicolon in a profile name", r"C:\Users\zed;bob\x", ("zed", "bob")),
    ("quoted path segment", "C:\\Users\\\"Ann Zedsmith\"\\x", ("Ann", "Zedsmith")),
    ("relative profile path", r"cd Users\zedbob\x", ("zedbob",)),
    ("URL-escaped profile path", "file:///C:%5CUsers%5Czedbob%5Cx", ("zedbob",)),
    ("old Windows profile path", r"C:\Documents and Settings\zedbob\x", ("zedbob",)),
    ("home path with backslashes", r"\\wsl$\Ubuntu\home\zedbob\x", ("zedbob",)),
    ("SID glued to text", "TaskUser" + _SID + "Core", ("1111111111", "3333333333", "1001")),
    ("SID after a hyphen", "x-" + _SID, ("1111111111",)),
    ("SID with a fifth number", _SID + "-500", ("1111111111", "-500")),
    ("cut SID", "S-1-5-21-1111111111-2222222222", ("1111111111",)),
    ("Entra ID SID", "S-1-12-1-1111111111-2222222222-3333333333-4444444444", ("1111111111",)),
    ("SID with underscores", _SID.replace("-", "_"), ("1111111111",)),
    ("e-mail, non-ASCII name", "from zoëq@zedcorp.test", ("zo", "zedcorp")),
    ("e-mail, apostrophe", "from sean.o'zedbrien@zedcorp.test", ("sean", "zedbrien")),
    ("e-mail, non-ASCII domain", "from annazed@zédcorp.test", ("annazed", "dcorp")),
    ("e-mail, punycode TLD", "to annazed@zedcorp.xn--p1ai", ("annazed", "zedcorp", "p1ai")),
    ("e-mail, URL-escaped", "x?u=annazed%40zedcorp.test", ("annazed", "zedcorp")),
    ("e-mail, quoted name", '"anna zed"@zedcorp.test', ("anna", "zedcorp")),
    ("user@host", "ssh annazed@zedsrv1 uptime", ("annazed", "zedsrv1")),
    ("user@address", "ssh annazed@192.168.77.23 uptime", ("annazed", "192.168")),
    ("user@[IPv6]", "scp annazed@[" + _V6 + "]:/x", ("annazed", "a1b2")),
    ("account in a URL", "https://annazed:x@git.zedcorp.test/x", ("annazed", "zedcorp")),
    ("IPv4 between underscores", "type log_192.168.77.23_old.txt", ("192.168",)),
    ("IPv4 glued to a letter", "ip192.168.77.23x", ("192.168",)),
    ("IPv4 with dashes", "host ip-192-168-77-23 up", ("192-168",)),
    ("IPv4 after an SNMP OID", "1.3.6.1.2.1.4.20.1.1.192.168.77.23", ("77.23",)),
    ("IPv6 after a label", "addr:" + _V6 + " end", ("a1b2", "7788")),
    ("IPv6 before a full stop", "peer " + _V6 + ".", ("a1b2",)),
    ("IPv6 before a colon", _V6 + ": refused", ("a1b2",)),
    ("IPv6 between underscores", "log_" + _V6 + "_old", ("a1b2",)),
    ("IPv6 with an IPv4 tail", "2001:db8:a1b2::192.168.77.23", ("a1b2", "192.168")),
    ("IPv6 after a hex-letter label", "add:2001:db8:a1b2:c3d4:e5f6:7788:99aa:bbcc", ("a1b2", "bbcc")),
    ("MAC after a label", "mac:" + _MAC, ("1b:2c",)),
    ("MAC before a colon", _MAC + ": timeout", ("1b:2c",)),
    ("MAC before a dash", _MAC.replace(":", "-") + "-eth0", ("1b-2c",)),
    ("two MACs in an iptables line", "MAC=" + _MAC + ":aa:bb:cc:dd:ee:01:08:00 SRC=", ("1b:2c", "bb:cc")),
    ("MAC, Cisco form", "host 0a1b.2c3d.4e5f on Gi0/1", ("0a1b", "2c3d")),
    ("MAC, no separator", "client 0A1B2C3D4E5F lease", ("0A1B2C3D4E5F",)),
    ("MAC, 0x form", "network address 0x001122334455", ("001122334455",)),
    ("MAC with underscores", _MAC.replace(":", "_"), ("1b_2c",)),
    ("MAC without leading zeros", "0:1b:2c:3:4e:5f", ("1b:2c",)),
    ("user=DOMAIN\\name", r"login user=ZEDCORP\annazed ok", ("annazed", "ZEDCORP")),
    ("user= with a space", 'user="Anna Zedmann" ok', ("Anna", "Zedmann")),
    ("user=, non-ASCII", "user=zoëzed ok", ("zo", "zed")),
    ("user=, two letters", "user=zq ok", ("zq",)),
    ("user= in escaped JSON", r'{\"user\": \"annazed\"}', ("annazed",)),
    ("prefixed user=", "target_user=annazed TargetUserName: annazed", ("annazed",)),
    ("AWS ARN", "by arn:aws:iam::123456789012:user/annazed ok", ("annazed", "123456789012")),
    ("S3 ARN, profile folder with a space", "GetObject arn:aws:s3:::zq-files/home/Anna Zedmann/report.pdf ok",
     ("Anna", "Zedmann")),
    ("S3 ARN, Windows profile folder", "arn:aws:s3:::zq-files/Users/Anna Zedmann/Desktop/x.docx", ("Anna", "Zedmann")),
    ("S3 ARN, profile folder with &", "arn:aws:s3:::zq-files/home/Anna & Bob Zedmann/x", ("Anna", "Bob", "Zedmann")),
    ("host with an underscore", "log_zedsrv.zedcorp.test", ("zedsrv", "zedcorp")),
    ("host, non-ASCII", "to zédsrv.fr now", ("dsrv",)),
    ("Windows default computer name", "from DESKTOP-ZED1234 now", ("ZED1234",)),
    ("UNC server", r"net use \\zedsrv1\share", ("zedsrv1",)),
    ("UNC server, forward slashes", "smbclient //zedsrv1/share", ("zedsrv1",)),
)
# The scrub does not handle these; publish must refuse them.
_REFUSED_ONLY = (
    ("spaced profile name cut in a sentence", r"C:\Users\Ann Marie Zedsmith logged in: ok", "profile-path"),
    ("name in front of an e-mail address", "From: Anna Zedmann <annazed@zedcorp.test>", "email"),
    ("unclosed user= value", 'user="Anna Zedmann', "user"),
    ("defanged IPv4", "192.168.77[.]23", "ipv4"),
    ("full-width digits and dots", "\uff11\uff10\uff0e\uff10\uff0e\uff10\uff0e\uff15", "ipv4"),
    ("zero-width character inside", "192.168.\u200b77.23", "ipv4"),
    ("HTML-escaped e-mail", "annazed&#64;zedcorp", "email"),
    ("binary SID", "0105000000000005150000004712a1b2c3d4e5f60718293a4b5c", "sid"),
)


def test_scrub_shapes_and_rescan():
    """Each shape was missed or cut by the old patterns. The scrub must remove it, the
    re-scan must pass the result, and the re-scan must see the raw value on its own."""
    for what, text, parts in _SHAPES:
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        msg = out["message"].lower()
        check(not any(p.lower() in msg for p in parts), f"{what}: value survived the scrub")
        check(lab.find_private(out) == [], f"{what}: re-scan refuses the scrubbed text: {lab.find_private(out)}")
        check(lab.find_private({"message": text}), f"{what}: re-scan does not see the raw value")
    for what, text, kind in _REFUSED_ONLY:
        hits = lab.find_private(lab.Scrubber(b"k").scrub_doc({"message": text}))
        check(f"$.message: {kind}" in hits, f"{what}: publish would accept it ({hits})")


def test_rescan_shares_no_scrub_pattern():
    # Proves only this: with every pattern of the scrub switched off, the re-scan still
    # sees the raw form of each shape in _SHAPES. It cannot show that the two never
    # miss the same shape.
    used = set(re.findall(r"\b_[A-Z0-9]+(?:_[A-Z0-9]+)*_RE\b", Path(lab.__file__).read_text(encoding="utf-8")
                          .split("    def text(self", 1)[1].split("    def _walk(", 1)[0]))
    check(len(used) >= 12 and "_PROFILE_RE" in used, f"scrub patterns not found: {sorted(used)}")
    saved = {n: getattr(lab, n) for n in used}
    try:
        for n in used:
            setattr(lab, n, re.compile(r"(?!)"))  # matches nothing
        for what, text, _ in _SHAPES:
            check(lab._text_hits(text), f"{what}: the re-scan depends on a scrub pattern")
    finally:
        for n, rx in saved.items():
            setattr(lab, n, rx)


def test_scrub_joins_and_public_text():
    s = lab.Scrubber(b"k")
    user = s.name("user", "zedbob")
    for text in (r"C:\Users\zedbob\x", r"C:\\Users\\zedbob\\x", "ssh zedbob@10.0.0.5", r"user=ZEDCORP\zedbob",
                 "'C:\\Users\\zedbob' -x 'D:\\y'", "cp '/home/zedbob' '/home/zedeve/x'"):
        check(user in s.text(text), f"the user must keep one pseudonym: {s.text(text)}")
    check(len({re.search("mac-[0-9a-f]{12}", s.text(t)).group(0) for t in (  # type: ignore[union-attr]
        _MAC, _MAC.upper().replace(":", "-"), "0a1b.2c3d.4e5f", "0x0A1B2C3D4E5F", "a:1b:2c:3d:4e:5f")}) == 1,
        "one MAC must keep one pseudonym in every spelling")
    check(s.text("ip-10-0-0-5") == "ip-" + s.text("10.0.0.5"), "one IPv4 must keep one pseudonym")
    # a learned name is found in any case, next to "_", and without its domain
    out = lab.Scrubber(b"k").scrub_doc({"user": r"ZEDCORP\annazed", "host": "zedbox",
                                       "message": r"ANNAZED ran D:\annazed_old on ZEDBOX in zedcorp"})
    check(not re.search("annazed|zedbox|zedcorp", out["message"], re.I), f"learned name survived: {out['message']}")
    # public text stays readable and publishes
    for text in ("S-1-5-18 S-1-5-32-544 S-1-5-64-10 S-1-16-12288", "[Convert]::FromBase64String std::add",
                 "2026-12-10 17:34:15 status 0xC000006D", "id 4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f",
                 "https://localhost:8080/x", r"NT AUTHORITY\SYSTEM BUILTIN\Users", r"C:\Users\Public\x",
                 r"C:\Users\%USERNAME%\x", "_.map $x=@{a=1} Foo @args", "GET /home/ HTTP/1.1"):
        check(s.text(text) == text and lab._text_hits(text) == [],
              f"public text changed or refused: {s.text(text)} {lab._text_hits(text)}")


def test_publish_gaps_outside_the_patterns():
    d = scratch()
    base = {"alert_id": "alert-0123456789ab"}
    # a name given as a JSON number
    out = lab.Scrubber(b"k").scrub_doc({"user": 481516, "ok": True})
    check("481516" not in json.dumps(out) and out["ok"] is True, f"numeric name survived: {out}")
    for i, (what, rec) in enumerate((("numeric name", {**base, "user": 481516}),
                                     ("address in a rule fact", {**base, "rule_title": "burst from 192.168.77.23"}),
                                     ("private value as a key", {**base, "m": {"annazed@zedcorp.test": {"user": "zq"}}}))):
        try:
            publish(stamped_dir(d / f"g{i}", [rec]), d / f"dst{i}")
            check(False, f"publish must REFUSE: {what}")
        except ValueError as exc:
            check(not any(p in str(exc) for p in ("481516", "192.168", "annazed", "zq")), f"{what}: value echoed: {exc}")
    # a repeated JSON key: json keeps the last value, so the first was copied unseen
    dup = stamped_dir(d / "dup", [{**base, "message": "ok"}])
    line = (dup / "alerts.jsonl").read_text(encoding="utf-8").replace('"message": "ok"', '"message": "zedbob", "message": "ok"')
    (dup / "alerts.jsonl").write_text(line, encoding="utf-8")
    publish(dup, d / "dst_dup")
    check("zedbob" not in (d / "dst_dup" / "alerts.jsonl").read_text(encoding="utf-8"), "hidden repeated key was published")
    # the file name is published too
    named = stamped_dir(d / "named", [base])
    (named / "alerts.jsonl").rename(named / "log_192.168.77.23.jsonl")
    try:
        publish(named, d / "dst_named")
        check(False, "a private file name must refuse")
    except ValueError as exc:
        check("192.168" not in str(exc), f"file name echoed: {exc}")


def test_scrub_is_linear_on_long_tokens():
    # An encoded command line is one long token; the old patterns needed minutes for this.
    start = time.monotonic()
    for token in ("a" * 50_000, "0a1b2c3d" * 6_000, "a." * 25_000):
        lab._text_hits(lab.Scrubber(b"k").text(token))
    check(time.monotonic() - start < 30, f"long tokens took {time.monotonic() - start:.0f} s")


# One made-up fixture per finding of the review of PR #351.
# (finding, text, parts): the scrub removes the parts, the re-scan passes the result
# and sees the raw text on its own.
_F_REPLACED = (
    ("1 LDAP name", "changed CN=Anna Zedmann,OU=Sales,DC=zedcorp,DC=test (by x)", ("Zedmann", "zedcorp", "Sales")),
    ("2 DOMAIN\\user", r"icacls D:\x /grant OTHERZED\annazed:F", ("annazed", "OTHERZED")),
    ("2 domain\\user, lower case", r"schtasks /ru otherzed\svc-zedsql /tr y", ("svc-zedsql", "otherzed")),
    ("3 acct= hostname=", 'acct="annazed" hostname=zedbox9 res=failed', ("annazed", "zedbox9")),
    ("3 Windows message layout", "Account Name:\t\tAnna Zedmann\r\nWorkstation Name:\tZEDBOX9\r\n",
     ("Zedmann", "zedbox9")),
    ("3 devname= srcname=", 'devname="ZEDFW9" srcname="ZEDBOX9"', ("zedfw9", "zedbox9")),
    ("3 JSON in a string", '{"user": {"name": "annazed"}, "host": "zedbox9", "owner": "bobzed"}',
     ("annazed", "zedbox9", "bobzed")),
    ("3 JSON list", '{"user":["annazed","bobzed"]}', ("annazed", "bobzed")),
    ("3 XML data", "<Data Name='TargetUserName'>annazed</Data>", ("annazed",)),
    ("3 hash rocket", '{:user=>"annazed"}', ("annazed",)),
    ("3 command switch", "wmic /node:ZEDSRV9 process list", ("zedsrv9",)),
    ("4 apostrophe", "login user=o'zedbrien ok", ("zedbrien",)),
    ("4 apostrophe in quotes", "login user='Sean O'Zedbrien' ok", ("Sean", "zedbrien")),
    ("6 UNC after text", r"Path:\\zedsrv1\share", ("zedsrv1",)),
    ("6 UNC long form", r"\\?\UNC\zedsrv1\share\x", ("zedsrv1",)),
    ("6 Mup device", r"\Device\Mup\zedsrv1\share", ("zedsrv1",)),
    ("6 URL with escaped slashes", r'{"url":"http:\/\/zedsrv1\/login"}', ("zedsrv1",)),
    ("6 labels ending in a digit", "to dc01.zedcorp1.lan1 now", ("dc01", "zedcorp1")),
    ("6 profile name after $", r"C:\Users\$annazed\x", ("annazed",)),
    ("6 /home2", "/home2/annazed/x", ("annazed",)),
    ("6 D:\\Profiles", r"D:\Profiles\annazed\x", ("annazed",)),
    ("6 personal share", r"\\zedsrv1\annazed$\x", ("annazed",)),
    ("7 H3C MAC", "MAC 0a1b-2c3d-4e5f learned", ("0a1b-2c3d",)),
    ("7 HP MAC", "port 3 0a1b2c-3d4e5f", ("0a1b2c",)),
    ("7 FTP PASV", "227 Entering Passive Mode (192,168,77,23,195,80)", ("192,168,77",)),
    ("8 VERP", "from=<bounce-77-annazed=zedcorp.test@list.zedmail.test>", ("annazed",)),
    ("8 SRS", "from=<SRS0=ab=cd=zedcorp.test=annazed@fwd.zedmail.test>", ("annazed", "zedcorp")),
    ("8 Kerberos instance", "Client: annazed/admin@ZEDCORP.TEST", ("annazed", "zedcorp")),
    ("8 & in the local part", "to anna&zed@zedcorp.test", ("anna",)),
    ("9 service principal", "TGS for cifs/ZEDSRV1 issued", ("zedsrv1",)),
    ("11 accountId in JSON", '{"accountId":"123456789012"}', ("123456789012",)),
    ("11 account in prose", "assumed role in account 123456789012", ("123456789012",)),
)
# (finding, text, kind): not replaced, so publish must refuse.
_F_REFUSED = (
    ("4 second word after User Name", "User Name: Anna Zedmann logged on", "user"),
    ("4 comma name", "user=Zedmann,Anna ok", "user"),
    ("1 LDAP name without DC=", "uid=annazed,ou=people,o=zedorg", "ldap-name"),
    ("3 lone CN=", "subject CN=Anna Zedmann", "labelled-name"),
    ("6 MAC of digits only", "lease for 005056123456 renewed", "mac"),
    ("6 MAC of letters only", "client aabbccddeeff lease", "mac"),
    ("6 dashes and a port", "conn 192-168-77-23-443 closed", "ipv4"),
    ("6 underscores and a port", "flow_192_168_77_23_443", "ipv4"),
    ("6 date in front", "dump 2026-12-22-192-168-77-23", "ipv4"),
    ("6 default name without a digit", "from desktop-qwertzu now", "host"),
    ("7 spaced MAC", "client 0A 1B 2C 3D 4E 5F", "mac"),
    ("7 DUID", "DUID 000100012a3b4c5d0a1b2c3d4e5f", "mac"),
    ("7 HP MAC with a colon", "port 3 0a1b2c:3d4e5f", "mac"),
    ("7 wildcard address", "allow 192.168.77.*", "ipv4"),
    ("7 short CIDR", "route 192.168.77/24", "ipv4"),
    ("7 auditd socket address", "saddr=02000016C0A84D170000000000000000", "ipv4"),
    ("low: parenthesis after a profile name", r"C:\Users\Anna (Zedmann) logged in: ok", "profile-path"),
    ("low: two spaces in a profile name", r"C:\Users\Anna  Zedmann logged in: ok", "profile-path"),
)
_DN = "CN=Anna Zedmann,OU=Sales,DC=zedcorp,DC=test"
# (finding, record, parts) for values that sit in fields, or are learned from one
_F_RECORDS = (
    ("9 siem.tenant", {"siem": {"tenant": "zedcustomer"}}, ("zedcustomer",)),
    ("9 directory fields", {"unmapped": {"directory": {"object_dn": _DN, "value": "cifs/ZEDSRV9"}}},
     ("Zedmann", "zedcorp", "ZEDSRV9")),
    ("9 ot and mcp fields", {"unmapped": {"ot": {"server_id": "zedplc9"}, "mcp": {"server": "zedcrm"}},
                             "message": "read_file on zedplc9"}, ("zedplc9", "zedcrm")),
    ("9 keys in foreign data", {"TargetUserName": "annazed", "ComputerName": "zedbox9", "src_user": "bobzed",
                                "owner": "zedowner", "email_addr": "evezed"},
     ("annazed", "zedbox9", "bobzed", "zedowner", "evezed")),
    ("9 Name/Value pair", {"data": [{"Name": "TargetUserName", "Value": "annazed"}]}, ("annazed",)),
    ("5 short host name", {"device": {"hostname": "zedbox.zedcorp.test"}, "message": "logon on ZEDBOX ok"},
     ("zedbox",)),
    ("5 NetBIOS domain", {"device": {"domain": "zedcorp.test"}, "message": "domain ZEDCORP ok"}, ("zedcorp",)),
    ("5 computer account", {"user": {"name": "ZEDBOX$"}, "message": "logon from ZEDBOX ok"}, ("zedbox",)),
    ("5 numeric name", {"user": 481516, "message": "badge 481516 refused"}, ("481516",)),
    ("5 e-mail field", {"email_addr": "annazed@zedcorp.test", "message": "for annazed ok"}, ("annazed",)),
    ("1 name learned from a DN", {"unmapped": {"directory": {"object_dn": _DN}}, "message": "reset for Anna Zedmann"},
     ("Zedmann",)),
)
# A learned name that only shows once escapes are undone: the whole field goes.
_F_ESCAPED = (("URL", "Anna Zedmann", "q=Anna%20Zedmann"), ("plus", "Anna Zedmann", "q=Anna+Zedmann"),
              ("JSON", "zo\u00ebzed", r"hi zo\u00ebzed ok"), ("combining accent", "zo\u00ebzed", "hi zoe\u0308zed ok"),
              ("sharp s", "strau\u00dfzed", "hi STRAUSSZED ok"))
# Ordinary text: scrub what it must, then publish has to accept it.
_ORDINARY = (
    "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
    "npm install @types/node@20.11.5 lodash@4.17.21", "/usr/lib/systemd/system/getty@tty1.service:12: Unknown key",
    "docker pull registry.example.test/app@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    r"C:\Program Files (x86)\Foxit Software\Foxit Reader\FoxitPDFReader.exe",
    r"NT AUTHORITY\SYSTEM started C:\Windows\System32\cmd.exe", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"Window Manager\DWM-1 S-1-5-90-0-1", "GET /users/42 HTTP/1.1", "Started Session 4711 of User root.",
    "to=annazed@zedcorp.test, size=12", "KB5034123 installed 2026-12-22-10-00-00", "build 10.0.26300.1234",
    "sudo:   annazed : TTY=pts/0 ; PWD=/home/annazed ; USER=root ; COMMAND=/bin/ls", "203.0.113.9: Connection refused",
    r"icacls D:\x /grant OTHERZED\annazed:F",
    "Account Name:\t\t-", "GUID 4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f", "cd /home/$USER && ls", "python3.11 -V",
)


def test_review_findings():
    for what, text, parts in _F_REPLACED:
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(not any(p.lower() in out["message"].lower() for p in parts), f"{what}: survived: {out['message']!r}")
        check(lab.find_private(out) == [], f"{what}: scrubbed text refused: {lab.find_private(out)}")
        check(lab.find_private({"message": text}), f"{what}: re-scan does not see the raw text")
    for what, text, kind in _F_REFUSED:
        hits = lab.find_private(lab.Scrubber(b"k").scrub_doc({"message": text}))
        check(f"$.message: {kind}" in hits, f"{what}: publish would accept it ({hits})")
    for what, rec, parts in _F_RECORDS:
        out = lab.Scrubber(b"k").scrub_doc(rec)
        dump = json.dumps(out, ensure_ascii=False).lower()
        check(not any(p.lower() in dump for p in parts), f"{what}: survived: {dump}")
        check(lab.find_private(out) == [], f"{what}: scrubbed record refused: {lab.find_private(out)}")
    for what, name, text in _F_ESCAPED:
        s = lab.Scrubber(b"k")
        out = s.scrub_doc({"user": name, "message": text})
        check(re.fullmatch(r"user-[0-9a-f]{8}", out["message"]) and s.withheld == 1,
              f"5 {what}: learned name still readable: {out['message']!r}")


def _gets_out(record: dict, name: str) -> str:
    """What publish would accept although ``name`` is still in it, else ""."""
    out = lab.Scrubber(b"k").scrub_doc(record)
    dump = json.dumps(out, ensure_ascii=False).lower()
    return dump if name.lower() in dump and not lab.find_private(out) else ""


def test_a_second_word_or_a_bracketed_name_never_gets_out():
    second = ("user=Anna Zedmann logged on", "User: Anna Zedmann", "Display Name: Anna Zedmann", "Full Name: Anna Zedmann ok",
              "owner: Anna Zedmann", r"ZEDCORP\Anna Zedmann", "User Name: anna zedmann", "Full Name: anna zedmann",
              "login failed for user=Anna  Zedmann", "acct=Anna Zedmann")
    for text in second:
        check(not _gets_out({"message": text}, "zedmann"), f"second word of a name gets out: {text!r}")
    bracketed = ("user=<annazed>", "owner=(annazed)", "acct={annazed}", "login user = < annazed > ok", 'user: ("annazed")',
                 "user=<Anna Zedmann>", "Account Name: [Anna Zedmann]", "host=<annazed>", "hostname: (annazed)")
    for text in bracketed:
        name = "zedmann" if "Zedmann" in text else "annazed"
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(name not in out["message"].lower(), f"bracketed name survived: {out['message']!r}")
        check(lab.find_private({"message": text}), f"re-scan does not see {text!r}")


def test_a_spelled_or_broken_name_never_gets_out():
    letters = list("annazed")
    records = {f"known name broken by {ascii(sign)}": {"user": "annazed", "message": f"dir {sign.join(letters)} x"}
               for sign in ("\u25a0", "\ufe0f", "\U000e0100", "\n", " ", "_")}
    for sign in ("\u25a0", "\U000e0100", "\ufe00"):
        records[f"known name, one {ascii(sign)} inside"] = {"user": "annazed", "message": f"dir anna{sign}zed x"}
    records.update({
        "letters joined by a square": {"message": "note " + "\u25a0".join(letters)},
        "one letter per line": {"message": "\r\n".join(letters)},
        "one letter per field": {"unmapped": {f"f{i}": c for i, c in enumerate(letters)}},
        "one letter per field, gaps": {"unmapped": {f"f{i}": c for i, c in enumerate(["a", "-", "n", "n", "", "a"])}},
        "one letter per list item": {"process": {"argv": letters}},
    })
    for what, record in records.items():
        out = lab.Scrubber(b"k").scrub_doc(record)
        dump = json.dumps(out, ensure_ascii=False)
        spelled = any(x in dump for x in ("annazed", "\u25a0".join(letters[1:]), "a\\r\\nn\\r\\nn", '"f2": "n"', '"n", "n"',
                                          "anna\u25a0zed", "anna\U000e0100zed", "anna\ufe00zed"))
        spelled = spelled or any(sign.join(letters) in out.get("message", "") for sign in ("\ufe0f", "\U000e0100", "\n", " ", "_"))
        check(not spelled or lab.find_private(out), f"{what} gets out: {ascii(dump)}")


def test_the_new_refusals_leave_ordinary_lines_alone():
    for text in ("user=annazed logged on", "user=annazed Failed password", "User: annazed Logon Type: 3",
                 "owner: annazed Status: ok", r"ZEDCORP\annazed From 10.0.0.1", "user=<unknown>", "caller: (null)",
                 "owner=(none)", "user=<%s>", "exit codes 1 2 3 4", "see a, b and c", "User Name: annazed is locked"):
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(lab.find_private(out) == [], f"wrongly refused: {text!r} -> {out['message']!r} {lab.find_private(out)}")


def test_the_review_of_the_first_push():
    second = ("user=Anna \u0141azed", "user=\u0410\u043d\u043d\u0430 \u0417\u0435\u0434\u043c\u0430\u043d",
              "user=Anna Zedmann: denied", "user=Anna   Zedmann", "user=Anna\tZedmann", r"ZEDCORP\Anna \u017dedmann",
              "SourceUserName: annazed Zedmann")
    for text in second:
        name = text.split(":")[0].split()[-1] if text.endswith(": denied") else text.split()[-1]
        check(not _gets_out({"message": text}, name), f"second word gets out: {ascii(text)}")
    for text in ("owner=<<Zedmann>>", "SourceUserName: <Zedmann>", "TargetUserName=(Zedmann)", "user=< <Zedmann> >",
                 "DestinationUserName: <Zedmann>"):
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check("zedmann" not in out["message"].lower(), f"bracketed name survived: {out['message']!r}")
        check(lab.find_private({"message": text}), f"re-scan does not see {text!r}")
    for text in ("user=annazed Permission denied", "user=root Executing command", "tar -x -z -v -f a.tgz", "cd /a/b/c/d",
                 "Account Name:\t\tannazed\t\tSecurity ID:\t\tS-1-5-18", "user=annazed C:\\x",
                 "username:annazed usid:1 started from 198.51.100.7"):
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(lab.find_private(out) == [], f"wrongly refused: {text!r} -> {out['message']!r} {lab.find_private(out)}")


def test_second_words_are_judged_word_by_word():
    for text in ("user=bob owner: alice Zedmann", "user=Anna Zedmann type: x", "user=Anna Zedmann id: 4", "user=Anna Zedmann7",
                 "user=Anna, Zedmann", "user=Anna (Zedmann)", 'user="Anna" Zedmann', "user=Anna Zed Name: x",
                 "user=Anna de Zedmann logged on", "user=Anna Zedmann: denied", "Full Name: bob owner: alice Zedmann",
                 r"owner=ZEDCORP\bob acct: alice Zedmann", "user=anna login: bob Zedmann port: 4"):
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(not re.search("zed", out["message"], re.I) or lab.find_private(out), f"gets out: {out['message']!r}")
    for text in ("user=annazed usid:41 started cli session", "username:annazed usid:1 started from 198.51.100.7",
                 r"user=annazed C:\x", "User: annazed Logon Type: 3", "owner: annazed Status: ok",
                 "owner: annazed SubjectLogonId: 0x3e7", "user=annazed Failed password for root from 198.51.100.7"):
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(lab.find_private(out) == [], f"wrongly refused: {text!r} -> {out['message']!r} {lab.find_private(out)}")


def test_the_new_checks_stay_linear():
    mark = lab._MARK
    checks = [("brackets", lambda s: sum(1 for _ in lab._BRACKET_RE.finditer(s))),
              ("bracket re-scan", lambda s: sum(1 for _ in lab._SCAN_BRACKET_RE.finditer(s))),
              ("spelled", lambda s: sum(1 for _ in lab._SCAN_SPELLED_RE.finditer(s))),
              ("second words", lab._second_words)]

    def spent(run, line: str) -> float:
        best = 1e9
        for _ in range(3):
            start = time.monotonic()
            run(line)
            best = min(best, time.monotonic() - start)
            if best < 0.1:
                break
        return best

    for head in ("", "user=<", "user=anna ", f"user={mark} "):
        for piece in (" ", "aAaA", "a=", "a:", '"', "'", ".", "\\"):
            for what, run in checks:
                once = spent(run, head + piece * (100_000 // len(piece)))
                twice = spent(run, head + piece * (200_000 // len(piece)))
                check(once < 0.5, f"{what}: {once:.2f} s for {head!r} + {piece!r}")
                check(twice < 3 * once + 0.2, f"{what}: {once:.2f} s, twice the length {twice:.2f} s: {head!r} + {piece!r}")
    for line in ("user=anna " + "aAaA" * 25_000, "user=<" + " " * 100_000, "owner=(" + "\t " * 50_000, "user=<" * 16_000):
        start = time.monotonic()
        lab.find_private(lab.Scrubber(b"k").scrub_doc({"message": line}))
        check(time.monotonic() - start < 10, f"{line[:12]!r}: {time.monotonic() - start:.0f} s")


def test_ordinary_text_still_publishes():
    for text in _ORDINARY:
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(lab.find_private(out) == [], f"wrongly refused: {text!r} -> {lab.find_private(out)}")
    for path in sorted((ROOT / "contracts" / "rules").glob("*.yml")):
        for field in ("id", "title"):
            for m in re.finditer(rf"^{field}:\s*(.+?)\s*$", path.read_text(encoding="utf-8"), re.M):
                value = m.group(1).strip("\"'")
                check(lab.find_private({f"rule_{field}": value}) == [], f"rule {field} refused: {path.name}")


def test_review_files_ids_and_odd_input():
    d = scratch()
    base = {"alert_id": "alert-0123456789ab"}
    # 10: a host or machine name in a file name
    for i, name in enumerate(("DESKTOP-ZED1234.jsonl", "alerts-zedsrv1.zedcorp.test.jsonl")):
        src = stamped_dir(d / f"n{i}", [base])
        (src / "alerts.jsonl").rename(src / name)
        try:
            publish(src, d / f"dst_n{i}")
            check(False, f"file name {i} must refuse")
        except ValueError as exc:
            check("zed" not in str(exc).lower(), f"file name echoed: {exc}")
    rev = d / "rev"
    rev.mkdir()
    (rev / "zedbox9.jsonl").write_text(json.dumps({"alert_id": "a1", "device": {"hostname": "zedbox9"}}) + "\n",
                                       encoding="utf-8")
    rc, _, err = run(lab.main, ["scrub", "--dir", str(rev), "--out", str(d / "s_named")])
    check(rc == 2 and "zedbox9" not in err and not (d / "s_named").exists(), f"learned name in a file name: {rc} {err!r}")
    # rule facts: a title naming a server and a user
    title = lab._stamp({**base, "rule_title": "Logon to zedsrv1.zedcorp.test by user=annazed"})
    check({"$.rule_title: host", "$.rule_title: user"} <= set(lab.find_private(title)), "private title accepted")
    # old dumps listed counted values among the event ids
    uid = "4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f"
    rec = {**base, "missing_event_ids": [uid, "annazed", "zedbox9"]}
    out = lab.Scrubber(b"k").scrub_doc(rec)
    check(out["missing_event_ids"][0] == uid and "annazed" not in json.dumps(out) and "zedbox9" not in json.dumps(out),
          f"missing ids: {out['missing_event_ids']}")
    check(lab.find_private(out) == [], f"scrubbed ids refused: {lab.find_private(out)}")
    check(len(lab.find_private(rec)) == 2, f"raw ids accepted: {lab.find_private(rec)}")
    # a cut emoji must not leave an empty file that publish then accepts
    cut = d / "cut"
    cut.mkdir()
    (cut / "alerts.jsonl").write_text(json.dumps({"alert_id": "a1", "message": "wait \ud83d"}) + "\n", encoding="utf-8")
    rc, _, err = run(lab.main, ["scrub", "--dir", str(cut), "--out", str(d / "s_cut")])
    check(rc == 0 and len(jl(d / "s_cut" / "alerts.jsonl")) == 1, f"cut emoji: rc={rc} {err!r}")
    hollow = d / "hollow"
    hollow.mkdir()
    (hollow / "alerts.jsonl").write_text("", encoding="utf-8")
    try:
        publish(hollow, d / "dst_hollow")
        check(False, "an empty file must refuse")
    except ValueError as exc:
        check("refuses to publish" in str(exc), f"unclear refusal: {exc}")


# (row, record text): a rule that runs before the label rules took the label word,
# so the name behind it was published.
_TAKEN_LABELS = (
    ("table: MCP argument, line break", r'{"text": "login failed\nuser=annazed"}'),
    ("table: host/username", "Invalid host/username: annazed"),
    ("table: DOMAIN\\username", r"Unknown DOMAIN\username: annazed"),
    ("table: escaped tab", r'level=error msg="login failed\tuser=annazed"'),
    ("MCP, name then words", r'{"text": "login failed\nUser: annazed is locked"}'),
    ("acct= after a break", r"login failed\r\nacct=annazed"),
    ("hostname= after a break", r"server up\nhostname=annazed"),
    ("Account Name after a break", r"x\r\nAccount Name: annazed"),
    ("indented label", r"x\n\tworkstation: annazed"),
    ("service prefix", "ldap/account: annazed"),
    ("//username", "//username: annazed"),
    ("dotted label", "ssh.account: annazed"),
    ("dotted label, =", "src.hostname=annazed"),
    ("user.name", "actor.user.name: annazed"),
    ("value that is itself a label", "login: acct=annazed"),
)


def test_labels_are_not_taken():
    for what, text in _TAKEN_LABELS:
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check("annazed" not in out["message"], f"{what}: survived: {out['message']!r}")
        check(lab.find_private(out) == [], f"{what}: scrubbed text refused: {lab.find_private(out)}")
    # the re-scan sees the class by itself: a pseudonym where the label was
    for text in ("Invalid host/host-0a1b2c3d: annazed", r"Unknown host-0a1b2c3d\user-0a1b2c3d: annazed",
                 r"login host-0a1b2c3d\user-0a1b2c3d=annazed", "host-0a1b2c3d: annazed"):
        check("$.message: eaten-label" in lab.find_private({"message": text}), f"publish would accept: {text!r}")


# Another rule took the label word, so the name behind a user or host label stayed.
_STILL_BEHIND = (
    "login: user: @annazed joined",
    "Login: username = @annazed joined",
    "host: user: @annazed ok",
    "owner: username: annazed@ (deleted)",
    "Invalid host/username: @annazed is locked",
    r"Unknown DOMAIN\username: @annazed is locked",
    "host/username: annazed@: denied",
    "Wrong home/username: annazed is locked",
    "Missing Users/username: annazed is locked",
    "arn:aws:iam::123456789012:user: annazed is locked",
    "OU=Sales,DC=user: annazed is locked",
    "Wrong home/hostname: zedsrv9 is down",
    "login: host: @zedsrv9 up",
    "arn:aws:iam::123456789012:host: zedsrv9 is down",
    r"Unknown DOMAIN\acct: @annazed is locked",  # "@name" is no address: the label rule takes it first
    "Invalid host/acct: @annazed",
    "ldap/acct: @annazed ok",
    r"/home//home/annazed/x",
    "C:\\Users\\\\Users\\annazed\\x",
)


def test_a_name_behind_a_label_never_stays():
    for text in _STILL_BEHIND:
        name = "zedsrv9" if "zedsrv9" in text else "annazed"
        out = lab.Scrubber(b"k").scrub_doc({"message": text})
        check(name not in out["message"], f"{name} survived {text!r}: {out['message']!r}")
        check(lab.find_private(out) == [], f"{text!r} refused: {lab.find_private(out)}")
    # control: an empty user field costs one word, no other word, number or field
    rec = {"message": "user= from 10.0.0.1; denied from policy 4624", "detail": "from user list 4624"}
    out = lab.Scrubber(b"k").scrub_doc(rec)
    check("; denied from policy 4624" in out["message"], f"words blanked: {out['message']!r}")
    check(out["detail"] == rec["detail"], f"another field changed: {out['detail']!r}")


def test_no_random_shape_leaves_a_name_behind_a_user_label():
    # Context, label, separator, quoting, value and ending at random, with a fixed seed.
    parts = (
        ("", "x ", r"login failed\n", "login: ", "account: ", "host: ", "owner: ", "acct=", "host/", "ldap/",
         "DOMAIN\\", "home/", "/home/", "Users/", "//", "ssh.", "arn:aws:iam::123456789012:", "OU=Sales,DC=", "CN=",
         "user: "),
        ("user", "User", "username", "user_name", "user name", "userName", "user.name"),
        ("=", ": ", ":", " = ", "=>"),
        ("{}", '"{}"', "'{}'"),
        ("annazed", "@annazed", "annazed@", "annazed.", "ZEDCORP\\annazed", "annazed@zedcorp.test",
         "annazed%40zedcorp.test"),
        ("", " is locked", " ok", ": denied", " (deleted)", "; next", r"\nretry"),
    )
    rnd, left = random.Random(351), []
    for _ in range(3000):
        before, label, sep, quote, value, after = (rnd.choice(p) for p in parts)
        text = before + label + sep + quote.format(value) + after
        out = lab.Scrubber(b"k").scrub_doc({"message": text})["message"]
        if "annazed" in out:
            left.append((text, out))
    check(not left, f"{len(left)} of 3000 keep the name, e.g. {left[:3]}")


# Names main keeps clean that another rule had hidden from the label: (text, what must go).
_REWRITTEN = (
    # behind a plain slash an escaped one belongs to the folder name
    ("/home/ZEDCORP%5Cannazed/x", "annazed"),
    ("C:\\Users\\ZEDCORP%5Cannazed\\x", "annazed"),
    ("GET /home/ZEDCORP%2Fannazed HTTP/1.1", "annazed"),
    ("/home/acct = ZEDCORP%5Cannazed is locked", "annazed"),
    # a label was taken and a piece of the value was rewritten by another rule
    ("Missing Users/user: annazed(192.168.7.5) logged off", "annazed"),
    ("Wrong home/username: annazed-10.1.2.3 is locked", "annazed"),
    ("Wrong home/username: anna-zedmann is locked", "zedmann"),  # "anna" is a known name
    # an escaped separator ends a word
    ("Wrong home/username: ZEDCORP%5Cannazed is locked", "annazed"),
    ("Wrong home/username: ZEDCORP%2Fannazed is locked", "annazed"),
    # "name:/path" is no URL, and a long number can be a login
    ("Missing Users/username: annazed:/export/x", "annazed"),
    ("home/user: zedsrv9:/export/share mounted", "zedsrv9"),
    ("Wrong home/username: 7712345 is locked", "7712345"),
    # a quoted name is taken whole, spaces and all
    ('OU=q,DC=tenant="Anna Zedmann"\\x', "Zedmann"),
    ('/home//home/display_name=="Anna Zedmann"', "Zedmann"),
    ("Wrong home/owner: 'Anna Zedmann' is locked", "Zedmann"),
    # the other user labels, once a rule has taken one
    ("home/acct: annazed is locked", "annazed"),
    ("home/acct: 7712345 is locked", "7712345"),
    ("arn:aws:iam::123456789012:owner: annazed", "annazed"),
    # a profile can be called like the folder above it
    ("C:\\Users\\Home2\\Desktop\\x", "Home2"),
    ("C:\\Users\\Home\\Desktop\\x", "\\Home\\"),
)


def test_a_rewritten_value_behind_a_label_never_stays():
    for text, name in _REWRITTEN:
        out = lab.Scrubber(b"k").scrub_doc({"message": text, "user": {"name": "anna"}})
        check(name not in out["message"], f"{name} survived {text!r}: {out['message']!r}")
        check(lab.find_private(out) == [], f"{text!r} refused: {lab.find_private(out)}")
    # of an unquoted name behind a taken label only the first word goes; publish still refuses the rest
    out = lab.Scrubber(b"k").scrub_doc({"message": r"login: ok\nlogname=Anna Zedmann: denied"})
    check("Zedmann" not in out["message"] or lab.find_private(out) != [], f"published: {out['message']!r}")
    # a root written twice is a folder, not a name
    out = lab.Scrubber(b"k").scrub_doc({"message": "/home//home/annazed/x"})["message"]
    check(out.startswith("/home//home/user-"), f"folder word replaced: {out!r}")
    # where no label was taken, the other user labels change nothing more
    rec = {"message": "login: failed; the check failed for owner: nobody"}
    out = lab.Scrubber(b"k").scrub_doc(rec)["message"]
    check("the check failed for owner:" in out, f"words blanked: {out!r}")


def test_no_random_value_behind_a_label_stays():
    # Glued addresses, escaped separators, a partly known name and a number, with a fixed seed.
    context = ("", "Wrong home/", "Missing Users/", "host/", "DOMAIN\\", "login: ", "OU=x,DC=",
               "arn:aws:iam::123456789012:", r"\n", "/home/", "C:\\Users\\", "ldap/", "from ", "x=")
    user_labels = ("user", "username", "User Name")
    labels = (*user_labels, "acct", "account", "owner", "login", "host", "hostname", "computer")
    seps = ("=", ": ", " = ", '="', "='", ":", "=>")
    values = (("annazed", "annazed"), ("anna-zedmann", "zedmann"), ("ZEDCORP\\annazed", "annazed"),
              ("ZEDCORP%5Cannazed", "annazed"), ("ZEDCORP%2Fannazed", "annazed"), ("7712345", "7712345"),
              ("@annazed", "annazed"), ("anna.zedmann", "zedmann"))
    glues = ("", "(192.168.7.5)", "[10.0.0.5]", "#10.0.0.5", "+pc.zedcorp.test", "-10.0.0.5", "_x",
             "|10.0.0.5", ":/export/x", "://x", "/x", "%5Cx", "%2Fx", "@", "@zedcorp.test", "%40zedcorp.test",
             ".", "$", "!", ":22")
    ends = ("", " is locked", " from 10.0.0.1", r"\n", '"', "'", ": denied")
    profiles = ("/home/{}/x", "C:\\Users\\{}\\Desktop\\x", "/home//home/{}", "\\\\srv\\Users\\{}\\a",
                "file:///home/{}/x", "/home/{} x", "C:%5CUsers%5C{}%5Cx")
    rnd, left, cases = random.Random(351), [], 0
    while cases < 3000:
        value, name = rnd.choice(values)
        value += rnd.choice(glues)
        if rnd.random() < 0.25:
            template = rnd.choice(profiles)
            # "DOMAIN\name" in a path, and "DOMAIN%5Cname" in an escaped one, is two folders
            if "ZEDCORP\\" in value or ("%5C" in template and "ZEDCORP" in value):
                continue
            text = template.format(value)
        else:
            label = rnd.choice(labels)
            if name.isdigit() and label not in user_labels:
                continue  # behind the other labels a number is a number
            text = rnd.choice(context) + label + rnd.choice(seps) + value + rnd.choice(ends)
        cases += 1
        out = lab.Scrubber(b"k").scrub_doc({"message": text, "user": {"name": "anna"}})["message"]
        if name in out:
            left.append((text, out))
    check(not left, f"{len(left)} of {cases} keep the name, e.g. {left[:3]}")


def test_mcp_server_name_stays_in_its_field():
    d = scratch()
    rev = d / "rev"
    rev.mkdir()
    program = r"Process created: C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
    recs = [{"alert_id": "a1", "unmapped": {"mcp": {"server": "files"}}, "message": "tool call"},
            {"alert_id": "a2", "message": program},
            {"alert_id": "a3", "dst_endpoint": {"hostname": "files.zedcorp.test"}}]
    (rev / "alerts.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    rc, _, err = run(lab.main, ["scrub", "--dir", str(rev), "--out", str(d / "s")])
    check(rc == 0, f"scrub: {err!r}")
    rc, _, err = run(lab.main, ["publish", "--src", str(d / "s"), "--dst", str(d / "p"),
                                "--words", answered(d / "s", d / "words.jsonl")])
    check(rc == 0, f"a server called 'files' refused the whole set: {err!r}")
    first, second, _ = jl(d / "s" / "alerts.jsonl")
    check(first["unmapped"]["mcp"]["server"].startswith("host-"), f"server field kept: {first}")
    check("Program Files\\Microsoft Office" in second["message"], f"path rewritten: {second['message']}")


def test_scrub_and_rescan_stay_linear():
    # Each of these grew with the square of its length: seconds at 8,000 to 16,000 characters.
    for what, token in (("quotes inside a word", "a'" * 20_000), ("full-width digits", "\uff11" * 40_000),
                        ("other digits", "\u0661" * 40_000), ("backslashes after user", "user" + "\\" * 40_000),
                        ("a label's value in front of =", "acct=" + "a" * 40_000 + "=")):
        start = time.monotonic()
        lab._text_hits(lab.Scrubber(b"k").text(token))
        lab._text_hits(token)
        check(time.monotonic() - start < 10, f"{what}: {time.monotonic() - start:.0f} s")
    # the comparison with the raw text: many names behind labels, long label chains
    for what, token in (("names behind labels", " ".join(f"user=n{i} n{i}" for i in range(2_500))),
                        ("a chain of user labels", "user=" * 8_000), ("a chain of host labels", "host:" * 8_000),
                        ("slashes after a profile root", "/home" + "/" * 40_000 + "%5C"),
                        ("escaped separators", "home" + "%5C" * 13_000),
                        ("rewritten values", " ".join(f"Users/user: zed{i}-10.1.2.3" for i in range(1_200)))):
        start = time.monotonic()
        lab.find_private(lab.Scrubber(b"k").scrub_doc({"message": token}))
        check(time.monotonic() - start < 10, f"{what}: {time.monotonic() - start:.0f} s")


def test_output_paths_must_be_ignored():
    # finding 9 (+7 --dst): refuse targets git check-ignore does not cover
    d = scratch()
    (d / "a.ndjson").write_text(json.dumps(alert("a1", "r1", ["e1"])) + "\n", encoding="utf-8")
    (d / "e.ndjson").write_text(json.dumps(event("e1")) + "\n", encoding="utf-8")
    rev = d / "rev"
    run(lab.main, ["export", "--alerts", str(d / "a.ndjson"), "--events", str(d / "e.ndjson"),
                   "--out", str(rev)])
    lbl = d / "labels.jsonl"
    run(lab.main, ["label", "--jsonl", str(lbl), "--alert-id", "a1", "--verdict", "fp"])
    tracked = ROOT / "tools" / "_labeller_guard_probe"
    outside = Path(tempfile.mkdtemp())
    try:
        for bad in (tracked, outside / "x"):
            for argv in (["export", "--alerts", str(d / "a.ndjson"), "--events", str(d / "e.ndjson"), "--out", str(bad)],
                         ["label", "--jsonl", str(bad / "l.jsonl"), "--alert-id", "z", "--verdict", "fp"],
                         ["scrub", "--dir", str(rev), "--out", str(bad)],
                         ["publish", "--src", str(rev), "--dst", str(bad)]):
                rc, _, err = run(lab.main, argv)
                check(rc == 2 and "refusing to write" in err, f"{argv[0]} -> {bad}: rc={rc} err={err!r}")
                check(not bad.exists(), f"{argv[0]} created {bad}")
            rc, _, err = run(real_grade.main, ["--review-dir", str(rev), "--labels", str(lbl), "--out", str(bad)])
            check(rc == 2 and not bad.exists(), f"grade wrote to unignored {bad}: rc={rc}")
    finally:
        shutil.rmtree(outside, ignore_errors=True)
        shutil.rmtree(tracked, ignore_errors=True)


def test_lane_end_to_end_and_grade_cli():
    d = scratch()
    alerts = [alert(f"r1:10.0.0.{i}:1", "r1", [f"e{i}"]) for i in range(1, 4)]
    (d / "a.ndjson").write_text("".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")
    (d / "e.ndjson").write_text("".join(json.dumps(event(f"e{i}", user="alice")) + "\n" for i in range(1, 4)),
                                encoding="utf-8")
    lbl = d / "labels.jsonl"
    rev, scr, pub, res = d / "rev", d / "scr", d / "pub", d / "res"
    steps = [["export", "--alerts", str(d / "a.ndjson"), "--events", str(d / "e.ndjson"), "--out", str(rev)]]
    for a, v in zip(alerts, ("tp", "fp", "fp")):
        steps.append(["label", "--jsonl", str(lbl), "--alert-id", a["alert_id"], "--verdict", v,
                      "--note", "alice 10.0.0.1"])
    steps += [["scrub", "--dir", str(rev), "--labels", str(lbl), "--out", str(scr)],
              ["publish", "--src", str(scr), "--dst", str(pub), "--words", str(d / "words.jsonl")]]
    for st in steps:
        if st[0] == "publish":
            answered(scr, d / "words.jsonl")
        rc, _, err = run(lab.main, st)
        check(rc == 0, f"lane step {st[0]} failed: {err!r}")
    rc, so, err = run(real_grade.main, ["--review-dir", str(pub), "--labels", str(pub / "labels.jsonl"),
                                        "--out", str(res)])
    check(rc == 0 and "n = tp+fp" in so and "LOW-N" in so, f"grade CLI: rc={rc} {err!r} {so!r}")
    check((res / "latest.json").exists(), "grade must write latest.json to the ignored dir")
    r1 = next(r for r in json.loads((res / "latest.json").read_text(encoding="utf-8"))["per_rule"] if r["rule_id"] == "r1")
    check(r1["n"] == 3 and r1["tp"] == 1 and r1["fp"] == 2, f"joined scrubbed labels wrong: {r1}")


def test_grade_precision_n_ci_orphans_dupes():
    labels = [
        {"alert_id": "a1", "verdict": "tp"},
        {"alert_id": "a2", "verdict": "fp"},
        {"alert_id": "a3", "verdict": "fp"},
        {"alert_id": "a4", "verdict": "unknown"},
        {"alert_id": "ghost", "verdict": "fp"},  # orphan
        {"alert_id": "b1", "verdict": "tp"},
        {"alert_id": "b1", "verdict": "fp"},     # duplicate: last wins
    ]
    review = {k: {"rule_id": "r1" if k[0] == "a" else "r2", "rule_title": "T"}
              for k in ("a1", "a2", "a3", "a4", "b1")}
    result = real_grade.grade(labels, review)
    check(result["marker"] == "single-site, owner-labelled", "marker missing")
    r1 = next(r for r in result["per_rule"] if r["rule_id"] == "r1")
    check(r1["precision"] == round(1 / 3, 4) and r1["n"] == 3 and r1["unknown"] == 1, f"r1 wrong: {r1}")
    lo, hi = r1["ci95"]
    check(lo is not None and 0 < lo < 1 / 3 < hi < 1, f"wilson interval wrong: {r1['ci95']}")
    check(r1["low_n"] is True, "n=3 must be flagged LOW-N")
    r2 = next(r for r in result["per_rule"] if r["rule_id"] == "r2")
    check(r2["fp"] == 1 and r2["tp"] == 0, f"duplicate must collapse last-wins: {r2}")
    check(all(r["rule_id"] != "(unmatched rule)" for r in result["per_rule"]), "orphans must not form a rule row")
    check(result["orphan_labels"] == 1 and result["duplicates_collapsed"] == 1, "orphan/dupe counts wrong")
    check(result["verdicts"] == {"tp": 1, "fp": 3, "unknown": 1}, f"verdicts wrong: {result['verdicts']}")
    one = real_grade.grade([{"alert_id": "x", "verdict": "tp"}], {"x": {"rule_id": "r"}})["per_rule"][0]
    check(one["precision"] == 1.0 and one["low_n"] and one["ci95"][0] < 0.5,
          f"1 label must not look like certainty: {one}")
    big = real_grade.grade([{"alert_id": str(i), "verdict": "tp"} for i in range(12)],
                           {str(i): {"rule_id": "r"} for i in range(12)})["per_rule"][0]
    check(big["low_n"] is False, "n=12 is not low-n")
    md = real_grade.render_markdown(result)
    check("single-site, owner-labelled" in md and "33.33%" in md and "LOW-N" in md, "markdown must show n/flag")


def test_grade_fails_loudly():
    d = scratch()
    rev = d / "grev"
    rev.mkdir()
    (rev / "alerts.jsonl").write_text(json.dumps({"alert_id": "a1", "rule_id": "r"}) + "\n", encoding="utf-8")
    rc, _, err = run(real_grade.main, ["--review-dir", str(rev), "--labels", str(d / "nope.jsonl"),
                                       "--out", str(d / "gres")])
    check(rc == 2 and "nope.jsonl" in err, f"missing labels file must exit 2: rc={rc} {err!r}")
    empty = d / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    rc, _, _ = run(real_grade.main, ["--review-dir", str(rev), "--labels", str(empty), "--out", str(d / "gres")])
    check(rc == 2, "no usable labels must exit 2")
    try:
        real_grade.load_labels(d / "nope.jsonl")
        check(False, "load_labels must raise on a missing file")
    except OSError:
        pass
    rc, _, _ = run(real_grade.main, ["--review-dir", str(d / "nodir"), "--labels", str(empty), "--out", str(d / "gres")])
    check(rc == 2, "missing review must exit 2")


def main() -> int:
    shutil.rmtree(SCRATCH, ignore_errors=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    tests = [test_export_join_and_omitted, test_write_review_header_and_readback,
             test_label_append_duplicate_and_verdicts,
             test_label_corrupt_line_refuses_and_preserves,
             test_scrub_recurses_all_leaves,
             test_pseudonyms_keyed_not_dictionary_reversible,
             test_ip_pseudonyms_consistent_and_collision_free,
             test_scrub_file_multiline_labels_and_note,
             test_publish_gate, test_scrub_mac_profile_path_sid, test_scrub_profile_path_user_with_spaces,
             test_scrub_shapes_and_rescan, test_rescan_shares_no_scrub_pattern, test_scrub_joins_and_public_text,
             test_publish_gaps_outside_the_patterns, test_scrub_is_linear_on_long_tokens,
             test_review_findings, test_ordinary_text_still_publishes, test_review_files_ids_and_odd_input,
             test_scrub_and_rescan_stay_linear, test_labels_are_not_taken,
             test_mcp_server_name_stays_in_its_field, test_a_name_behind_a_label_never_stays,
             test_no_random_shape_leaves_a_name_behind_a_user_label,
             test_a_rewritten_value_behind_a_label_never_stays, test_no_random_value_behind_a_label_stays,
             test_output_paths_must_be_ignored,
             test_a_second_word_or_a_bracketed_name_never_gets_out, test_a_spelled_or_broken_name_never_gets_out,
             test_the_new_refusals_leave_ordinary_lines_alone,
             test_the_review_of_the_first_push, test_second_words_are_judged_word_by_word, test_the_new_checks_stay_linear,
             test_lane_end_to_end_and_grade_cli,
             test_grade_precision_n_ci_orphans_dupes, test_grade_fails_loudly]
    try:
        for t in tests:
            t()
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)
    if FAILS:
        print(f"[FAIL] alert_labeller: {len(FAILS)} problem(s)")
        for f in FAILS[:200]:
            print("  -", f)
        return 1
    print(f"[OK] alert_labeller: {len(tests)} test groups - export+omitted, corrupt-label safety, "
          "recursive keyed scrub, publish re-scan gate, ignored-output guard, per-rule precision with n/CI")
    return 0


if __name__ == "__main__":
    sys.exit(main())
