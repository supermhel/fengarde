"""Tests for the word check of the labeller's publish step (tools/label_words.py).

Every name and address here is made up. The scratch files live under eval/real/out/
(git-ignored, publish refuses any other place) and are removed afterwards.

Run: python tools/test_label_words.py
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import alert_labeller as lab  # noqa: E402
import label_words as lw  # noqa: E402

FAILS: list[str] = []
SCRATCH = lab.REAL / "out" / f"_test_words_{os.getpid()}"
BASE = {"alert_id": "alert-0123456789ab"}


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(f"{sys._getframe(1).f_code.co_name}: {msg}")


def folder(name: str, *records: dict, file: str = "alerts.jsonl") -> Path:
    d = SCRATCH / name
    d.mkdir(parents=True)
    (d / file).write_text("".join(json.dumps(lab._stamp({**BASE, **r})) + "\n" for r in records), encoding="utf-8")
    return d


def words_of(*records: dict) -> dict[str, lw.Found]:
    return lab.new_word_check(None).unanswered([("alerts.jsonl", [{**BASE, **r} for r in records])])


def publish(src: Path, *more: str, words: Path | None = None) -> tuple[int, str, str, Path]:
    dst = src.with_name(src.name + "-pub")
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = lab.main(["publish", "--src", str(src), "--dst", str(dst),
                       "--words", str(words or src.with_name(src.name + ".words.jsonl")), *more])
    return rc, out.getvalue(), err.getvalue(), dst


def review(src: Path, answers: list[str], words: Path) -> tuple[bool, list[str]]:
    """The questions with typed answers: (all answered, what was shown and asked)."""
    asked: list[str] = []

    def ask(question: str) -> str:
        asked.append(question)
        if not answers:
            raise EOFError
        return answers.pop(0)

    c = lab.new_word_check(words)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        done = lw.review(c, c.unanswered(lab.read_scrubbed(src)), ask)
    return done, [out.getvalue(), *asked]


def test_stops_and_names_each_word_with_its_place() -> None:
    src = folder("stop", {"message": "ok"}, {"message": "backup for zedmann failed", "unmapped": {"site": "Zedhausen"}})
    rc, out, err, dst = publish(src)
    check(rc == 3 and not dst.exists(), f"rc={rc}, published={dst.exists()}")
    for text in ("  zedmann  (1x)\n      alerts.jsonl:2 $.message: backup for zedmann failed",
                 "  Zedhausen  (1x)\n      alerts.jsonl:2 $.unmapped.site: Zedhausen", "PRIVATE"):
        check(text in out, f"{text!r} not in {out!r}")
    check("one by one" in err and "zedmann" not in err, err)
    check("backup" not in lw.render(words_of({"message": "backup for zedmann failed"}))[0], "a public word was listed")


def test_what_is_listed() -> None:
    cases = (("a name in running text", {"message": "net user zedbob"}, "zedbob"),
             ("a capital makes another word", {"message": "Zedbob"}, "Zedbob"),
             ("a name that is also a Windows word", {"message": "changed by Mark"}, "Mark"),
             ("the same in lower case", {"message": "changed by mark"}, "mark"),
             ("a street", {"message": "Zedgasse 12 b"}, "Zedgasse"),
             ("a phone number", {"message": "call 0301234567"}, "0301234567"),
             ("a secret", {"message": "token=Zq7-xx81-LLp"}, "Zq7-xx81-LLp"),
             ("a second word behind a pseudonym", {"message": "user-0a1b2c3d zedmann"}, "zedmann"),
             ("glued to a pseudonym", {"message": "host-0a1b2c3dzed"}, "zed"),
             ("a key", {"unmapped": {"zedkey": 1}}, "zedkey"),
             ("a list", {"unmapped": {"argv": ["net", "zedbob"]}}, "zedbob"),
             ("a number under a free key", {"unmapped": {"badge": 77123}}, "77123"),
             ("a GUID in text", {"message": "id 4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f"}, "4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f"),
             ("an id key with a name", {"missing_event_ids": ["zedbob"]}, "zedbob"),
             ("encoded", {"message": base64.b64encode(b"logon by zedbob today").decode()}, "zedbob"),
             ("escaped", {"message": "z%65dbob"}, "zedbob"),
             ("a rule title that is not ours", {"rule_title": "Zedcorp logon"}, "Zedcorp"),
             ("a level that is not ours", {"level": "zedhigh"}, "zedhigh"),
             ("a first half in its own field", {"unmapped": {"first": "zed", "last": "mann"}}, "zed"),
             ("a second half in its own field", {"unmapped": {"first": "zed", "last": "mann"}}, "mann"),
             ("one letter in each field", {"unmapped": {"a": "z", "b": "e", "c": "d", "d": "b"}}, "z e d b"),
             ("one letter in each field, long keys", {"unmapped": {"first": "z", "next": "e", "then": "d", "last": "b"}}, "z e d b"),
             ("one letter in each key", {"unmapped": {"z": "ok", "e": "ok", "d": "ok", "b": "ok"}}, "z e d b"),
             ("one letter in each item", {"unmapped": {"argv": ["z", "e", "d", "b"]}}, "z e d b"),
             ("one letter after the other", {"message": "z-e-d-b"}, "z-e-d-b"),
             ("an address in four fields", {"unmapped": {"parts": ["10", "20", "30", "40"]}}, "10 20 30 40"))
    for what, rec, word in cases:
        found = words_of(rec)
        check(word in found, f"{what}: {word!r} not in {list(found)}")


def test_what_passes_unread() -> None:
    title = next(iter(sorted(t for t in lw._rule_texts() if " " in t)))
    for what, rec in (("pseudonyms", {"message": "user-0a1b2c3d@host-0a1b2c3d 198.18.4.5 word-0a1b2c3d alert-0123456789ab"}),
                      ("numbers of the schema", {"time": 1760000000123, "score": 88, "src_endpoint": {"port": 50123}}),
                      ("ids at their places", {"contributing_events": [{"siem": {"ingest_id": "4f1c2d3e-0a1b-4c2d-8e3f-0a1b2c3d4e5f",
                                                                                   "trace_id": "4f1c2d3e0a1b4c2d8e3f0a1b2c3d4e5f"}}],
                                               "missing_event_ids": ["4f1c2d3e0a1b4c2d"], "scrub_digest": "0a" * 32}),
                      ("numbers of an event", {"contributing_events": [{"time": 1760000000123, "class_uid": 3002, "type_uid": 300201,
                                                                        "dst_endpoint": {"port": 65535}, "siem": {"score": 100},
                                                                        "actor": {"process": {"pid": 4194304}}}]}),
                      ("a rule of this repository", {"rule_title": title, "level": "high", "verdict": "fp"}),
                      ("a syslog head", {"message": "Dec 24 21:30:04 host-0a1b2c3d user-0a1b2c3d[4021]: failed from port 50123"}),
                      ("dates with a time", {"message": "2026-12-24T21:30:04.123Z 24/Dec/2026:21:30:04 +0100"})):
        check(not words_of(rec), f"{what}: {list(words_of(rec))}")
    # only in exactly that form and place
    for rec in ({"message": "2026-12-24"}, {"message": "report 50123"}, {"message": title + " zed"}, {"rule_title": title + " zed"},
                {"message": "[4021]: x"}, {"score": "zed"}, {"message": "4f1c2d3e0a1b4c2d8e3f"}):
        check(words_of(rec), f"passed: {rec}")
    phone, card, name = 301234567, "4111111111111111", b"annazedmann-0001".hex()
    in_event = [{"contributing_events": [e]} for e in (
        {"src_endpoint": {"port": 65536}}, {"src_endpoint": {"port": phone}}, {"actor": {"process": {"pid": 4194305}}},
        {"time": phone}, {"time": 4915112345678}, {"siem": {"score": 101}}, {"siem": {"trace_id": card}},
        {"siem": {"ingest_id": name}}, {"siem": {"ingest_id": "616e6e617a65646d"}}, {"unmapped": {"port": 50123}},
        {"unmapped": {"siem": {"ingest_id": "4f1c2d3e0a1b4c2d"}}}, {"siem": {"ingest_id": "4f1c2d3e0a1b4c2d8e"}},
        {"siem": {"ingest_id": b"\0\0annazedmann\0\0\0".hex()}}, {"siem": {"ingest_id": b"\x81\x02annazedm\x9f\0\1\2\3\4".hex()}})]
    private: list[dict] = [
                *in_event, *({"unmapped": {k: phone}} for k in ("port", "pid", "time", "score")), {"unmapped": {"a": {"score": 777}}},
                {"port": 50123}, {"event_ids_total": phone}, {"trace_id": "4f1c2d3e0a1b4c2d"}, {"missing_event_ids": [card]},
                {"message": "port 65536"}, {"message": "port=99999"}, {"message": "logon, call Haus[1234567]: now"},
                {"message": "call host[123456]"},
                {"message": "sshd[4194305]: x"}, {"message": "sshd[0301234]: x"},
                {"unmapped": {"verdict": {"rule_title": title + "x"}}}]
    for rec in private:
        check(words_of(rec), f"passed: {rec}")


def test_each_word_gets_its_own_answer() -> None:
    src = folder("each", {"message": "zedmann and zedfrau, svc-zedmann", "unmapped": {"zedfrau": "Zedmann"}})
    words = src.with_name("each.words.jsonl")
    done, seen = review(src, ["", "all", "y", "a"], words)      # one answer among them, then the input ends
    check(not done and len(lw.Answers(words).of) == 1 and len(seen) == 6, f"{done} {seen} {lw.Answers(words).of}")
    rc, out, _, dst = publish(src, words=words)
    check(rc == 3 and not dst.exists() and "  zedfrau  " in out and "\n  zedmann  " not in out, f"{rc} {out}")
    done, _ = review(src, ["q"], words)
    check(not done and len(lw.Answers(words).of) == 1, "q stops")
    left = lab.new_word_check(words).unanswered(lab.read_scrubbed(src))
    done, seen = review(src, ["r" if w == "zedfrau" else "a" for w in left], words)
    check(done and len(seen) == 1 + len(left) and lw.Answers(words).of["zedfrau"] == "replace", f"all answered: {seen}")
    rc, _, err, dst = publish(src, words=words)
    text = (dst / "alerts.jsonl").read_text(encoding="utf-8") if rc == 0 else ""
    check(rc == 0 and "zedfrau" not in text and text.count("word-") == 2 and "zedmann" in text, f"{rc} {err} {text}")


def test_a_replacement_answers_for_the_longer_word() -> None:
    for i, (text, asked, gone) in enumerate((("zedmann, svc-zedmann", 1, "zedmann"), ("zedmann in /srv/zedmann/x", 2, "zedmann"),
                                             ("zedmann, zedbox-zedmann", 3, "zedmann"), ("only svc-zedmann", 1, "zedmann"))):
        src = folder(f"longer{i}", {"message": text})
        words = src.with_name(f"longer{i}.words.jsonl")
        c = lab.new_word_check(words)
        n = 0
        for _ in range(9):
            if not (found := c.unanswered(lab.read_scrubbed(src))):
                break
            check("svc-" + gone not in found or gone in found, f"{text}: {list(found)}")
            with contextlib.redirect_stdout(io.StringIO()):
                def ask(_question: str) -> str:
                    nonlocal n
                    n += 1
                    return "r"
                check(lw.review(c, found, ask), text)
        rc, out, err, dst = publish(src, words=words)
        text_out = (dst / "alerts.jsonl").read_text(encoding="utf-8") if rc == 0 else ""
        check(rc == 0 and gone not in text_out and n <= asked, f"{text}: {rc}, {n} questions, {out} {err} {text_out}")
    # what the replacement leaves of a longer word is still asked about
    c = lab.new_word_check(None)
    c.answers.add("zedmann", "replace")
    left = c.unanswered([("alerts.jsonl", [{**BASE, "message": "zedbox-zedmann svc-zedmann"}])])
    check("zedbox" in left and not any("zedmann" in w for w in left), f"{list(left)}")


def test_a_word_that_explained_the_next_one() -> None:
    """After a replacement the records are scanned again: behind "login: none" a name is not seen, behind a pseudonym it is."""
    src = folder("again", {"message": "login: none Anna"})
    words = SCRATCH / "again.words.jsonl"
    a = lw.Answers(words)
    a.add("Anna", "accept")
    a.add("login", "accept")
    rc, out, err, dst = publish(src, words=words)
    check(rc == 0, f"with the name accepted and nothing replaced it is published: {rc} {out} {err}")
    shutil.rmtree(dst, ignore_errors=True)
    a.add("none", "replace")
    rc, _, err, dst = publish(src, words=words)
    check(rc == 2 and not dst.exists() and "looks private after a word was replaced" in err and "Anna" not in err, f"{rc} {err}")


def test_the_next_run_asks_only_for_new_words() -> None:
    words = SCRATCH / "next.words.jsonl"
    done, _ = review(folder("next1", {"message": "zedmann"}), ["a"], words)
    check(done and publish(SCRATCH / "next1", words=words)[0] == 0, "first run")
    check(json.loads(words.read_text(encoding="utf-8")) == {"word": "zedmann", "answer": "accept"}, words.read_text(encoding="utf-8"))
    src = folder("next2", {"message": "zedmann zedneu Zedmann"})
    rc, out, _, _ = publish(src, words=words)
    check(rc == 3 and "  zedneu  " in out and "  Zedmann  " in out and "  zedmann  " not in out, out)


def test_replaced_words_are_gone() -> None:
    words = SCRATCH / "gone.words.jsonl"
    a = lw.Answers(words)
    for w in ("zedbob", "77123", "svc-zed", "svc", "zed"):
        a.add(w, "replace")
    src = folder("gone", {"message": "by zedbob, ZEDBOB2", "unmapped": {"zedbob": 77123, "x": "svc-zed"}}, {"message": "zedbob"})
    a.add("ZEDBOB2", "accept")
    rc, out, err, dst = publish(src, words=words)
    check(rc == 0, f"{rc} {err} {out}")
    if rc == 0:
        text = (dst / "alerts.jsonl").read_text(encoding="utf-8")
        recs = [json.loads(line) for line in text.splitlines()]
        check(not any(w in text for w in ("zedbob", "77123", "svc")), text)
        check(recs[1]["message"] in recs[0]["message"] and recs[1]["message"] in recs[0]["unmapped"], "one word, one pseudonym")
        check(all(lab.is_scrubbed(r) for r in recs), "the stamp fits the new text")
        check("77123" not in (src / "alerts.jsonl").read_text(encoding="utf-8").replace("77123", "", 1), "the source is not changed")


def test_what_cannot_be_replaced_stops() -> None:
    cases: tuple[tuple[dict, str], ...] = (({"message": base64.b64encode(b"logon by zedbob today").decode()}, "zedbob"),
                                           ({"unmapped": {"a": "1", "b": "22", "c": "3", "d": "44"}}, "1 22 3 44"))
    for i, (rec, word) in enumerate(cases):
        words = SCRATCH / f"left{i}.words.jsonl"
        src = folder(f"left{i}", rec)
        c = lab.new_word_check(words)
        for w in c.unanswered(lab.read_scrubbed(src)):
            c.answers.add(w, "replace" if w == word else "accept")
        rc, out, err, dst = publish(src, words=words)
        check(rc == 3 and not dst.exists() and word in out and "cannot be replaced" in err, f"{word}: {rc} {out} {err}")
    src = folder("file", {"message": "ok"}, file="zedcorp.jsonl")
    rc, out, _, dst = publish(src)
    check(rc == 3 and "the name of a file: zedcorp.jsonl" in out, out)


def test_a_broken_answer_file_stops() -> None:
    src = folder("broken", {"message": "ok"})
    for text in ("{", '{"word": "zed"}', '{"word": "*", "answer": "accept all"}', '["zed"]', '{"word": "", "answer": "accept"}'):
        words = SCRATCH / "broken.words.jsonl"
        words.write_text(text + "\n", encoding="utf-8")
        rc, _, err, dst = publish(src, words=words)
        check(rc == 2 and not dst.exists() and ":1:" in err, f"{text}: {rc} {err}")
    words.write_text('{"word": "*", "answer": "accept"}\n', encoding="utf-8")   # a sign is a word like any other: no pattern
    rc = publish(folder("star", {"message": "zedmann"}), words=words)[0]
    check(rc == 3, "'*' accepted everything")


def test_the_answers_are_never_committed() -> None:
    default = lab.build_parser().parse_args(["publish"]).words
    rc = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", "--", str(default)]).returncode
    check(rc == 0, f"{default} is not ignored")
    for copy in ("words.jsonl~", "words.jsonl.bak", ".words.jsonl.swp", ".words.jsonl.swo", "words.jsonl.orig"):
        rc = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", "--", str(default.with_name(copy))]).returncode
        check(rc == 0, f"{copy} is not ignored")
    src = folder("tracked", {"message": "ok"})
    rc, _, err, _ = publish(src, words=ROOT / "tools" / "words.jsonl")
    check(rc == 2 and "refusing to write" in err, f"{rc} {err}")


def test_the_list_cannot_steer_the_terminal() -> None:
    text = "\n".join(lw.render(words_of({"message": "zedmann \x1b[2J\u202e\r gone"})))
    check("zedmann" in text and not any(c in text for c in "\x1b\u202e\r"), repr(text))


def test_only_a_person_at_a_terminal() -> None:
    src = folder("tty", {"message": "zedmann zedfrau"})
    words = SCRATCH / "tty.words.jsonl"
    argv = [sys.executable, str(ROOT / "tools" / "alert_labeller.py"), "publish", "--review", "--src", str(src),
            "--dst", str(SCRATCH / "tty-pub"), "--words", str(words)]
    got = subprocess.run(argv, input="a\n" * 50, capture_output=True, text=True, timeout=60)
    check(got.returncode == 2 and "terminal" in got.stderr and not words.exists(), f"a pipe answered: {got}")
    if os.name != "posix":
        return
    import pty
    master, slave = pty.openpty()
    os.write(master, b"a\n" * 50)                # pasted before the first question: must not count
    p = subprocess.Popen(argv, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert p.stdout is not None
    seen = b""
    until = time.monotonic() + 60
    os.set_blocking(p.stdout.fileno(), False)

    def wait_for(what: bytes, count: int) -> None:
        nonlocal seen
        while seen.count(what) < count and time.monotonic() < until and p.poll() is None:
            seen += p.stdout.read() or b""      # type: ignore[union-attr]
            time.sleep(0.02)
        time.sleep(lw.QUIET_S + 0.5)             # the question follows after the quiet moment; then typing counts

    wait_for(b"[1 of 2]", 1)
    check(not words.exists(), "typed ahead, and it counted")
    os.write(master, b"a\n" * 50)                # one answer, the rest again too early
    wait_for(b"[2 of 2]", 1)
    check(len(lw.Answers(words).of) == 1, f"{lw.Answers(words).of}")
    os.write(master, b"q\n")
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
    check(p.returncode == 3 and len(lw.Answers(words).of) == 1 and not (SCRATCH / "tty-pub").exists(), f"{p.returncode}")
    os.close(master)
    os.close(slave)
    p.stdout.close()
    assert p.stderr is not None
    p.stderr.close()


def test_a_long_paste_that_is_still_arriving() -> None:
    """80 KB of answers, in pieces, while the questions are asked: none of them counts."""
    if os.name != "posix":
        return
    import pty
    import threading
    src = folder("paste", {"message": "zedmann zedfrau zedkind"})
    words = SCRATCH / "paste.words.jsonl"
    master, slave = pty.openpty()
    p = subprocess.Popen([sys.executable, str(ROOT / "tools" / "alert_labeller.py"), "publish", "--review", "--src", str(src),
                          "--dst", str(SCRATCH / "paste-pub"), "--words", str(words)],
                         stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert p.stdout is not None
    os.set_blocking(master, False)
    started = threading.Event()

    def paste() -> None:
        sent, until = 0, time.monotonic() + 30
        while (sent < 80_000 or not started.is_set()) and time.monotonic() < until and p.poll() is None:
            with contextlib.suppress(BlockingIOError):
                sent += os.write(master, b"a\n" * 200)
            time.sleep(0.01)

    t = threading.Thread(target=paste)
    t.start()
    first = p.stdout.read(1)        # the first question's word is on the screen while the paste goes on
    time.sleep(1.0)
    started.set()
    t.join()
    time.sleep(lw.QUIET_S + 0.5)
    check(first and p.poll() is None and not words.exists(), f"a paste answered: {p.poll()} {words.exists()}")
    os.set_blocking(master, True)
    with contextlib.suppress(OSError):
        os.write(master, b"q\n")
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    check(p.returncode == 3 and not (SCRATCH / "paste-pub").exists(), f"{p.returncode}")
    os.close(master)
    os.close(slave)
    p.stdout.close()


def main() -> int:
    shutil.rmtree(SCRATCH, ignore_errors=True)
    SCRATCH.mkdir(parents=True)
    tests = [f for name, f in globals().items() if name.startswith("test_")]
    try:
        for t in tests:
            t()
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)
    if FAILS:
        print(f"[FAIL] label_words: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] label_words: {len(tests)} test groups - publish names every unknown word with its place and stops; each one "
          "is accepted or replaced by a person at a terminal; the next run asks only for new ones")
    return 0


if __name__ == "__main__":
    sys.exit(main())
