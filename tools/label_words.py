#!/usr/bin/env python3
"""The word check of the labeller's publish step: a person sees every word the tool does not know.

``alert_labeller.py publish`` finds private values by their shape. This module turns the
question round, as the lab scrubber does, and with the same code and the same list of
public words (``PublicWords`` in ``scrub_verify.py``): every word that is neither on that
list nor a pseudonym is named with the place where it stands. ``publish`` goes on only when
a person has answered for each one: keep it, or replace it. There is no answer for all.

The answers are kept in a file that is never committed (``eval/real/words.jsonl``), so the
next run asks only about new words. That file can hold names: keep it private.

Passes unread. Each of these is a form, so another value that has it passes too; the guide says which:
  - a key that the event schema or the review record defines, wherever it stands;
  - a whole number in its own range at a place of ``_EVENT_NUMBERS`` or ``_RECORD_NUMBERS``;
  - an event id, trace id or digest at a place of ``_EVENT_IDS`` or ``_RECORD_IDS`` (``_is_id``);
  - the id and title of a rule in ``contracts/rules``, and the fixed values of ``level``,
    ``verdict``, ``kind`` and ``deck``, at the top of a record;
  - in text: a date with its time, a port number behind ``port`` and the process id behind the
    program at the start of a syslog line (``sshd[4321]:``).
What the list of public words itself lets through is in docs/guides/labelling.md.
"""
from __future__ import annotations

import dataclasses
import functools
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
import unicodedata
from pathlib import Path
from typing import Callable, Iterable, Optional

from scrub_verify import MARK, PublicWords, Verifier, _spelled

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
ACCEPT, REPLACE = "accept", "replace"
PLACES = 3          # places shown for one word
A_KEY = " (a key)"
AROUND = 60         # characters shown before and behind it

_RECORD_KEYS = frozenset("""alert_id rule_id rule_title level score time src_endpoint contributing_events missing_event_ids
    event_ids_omitted event_ids_total unmapped verdict deck kind alerts_digest scrubbed scrub_digest""".split())
_TIME = (946_684_800_000, 4_102_444_799_999)    # 2000 to 2099 in milliseconds
_PORT = (0, 65_535)
_PID = (0, 4_194_304)       # the highest one Linux gives; a longer number is asked about
_MANY = (0, 99_999)
# Where a number passes unread, and between which values. Not "any key of that name": a phone number fits
# under a "port" that a source made up.
_EVENT_NUMBERS = {
    "time": _TIME, "metadata.logged_time": _TIME, "siem.received_ms": _TIME, "siem.lineage.ts_ms": _TIME,
    "siem.clock_skew_ms": (-86_400_000, 86_400_000), "class_uid": (1000, 6999), "category_uid": (0, 99),
    "activity_id": (0, 99), "type_uid": (100_000, 699_999), "severity_id": (0, 99), "device.type_id": (0, 99),
    "siem.score": (0, 100), "src_endpoint.port": _PORT, "dst_endpoint.port": _PORT, "actor.process.pid": _PID,
    "actor.process.parent_process.pid": _PID, "siem.lineage.pid": _PID, "siem.lineage.ppid": _PID}
_RECORD_NUMBERS = {"time": _TIME, "score": (0, 100), "event_ids_omitted": _MANY, "event_ids_total": _MANY,
                   "src_endpoint.port": _PORT}
_EVENT_IDS = frozenset(("siem.ingest_id", "siem.trace_id"))
_RECORD_IDS = frozenset(("missing_event_ids", "alerts_digest", "scrub_digest"))
_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{64}")
_LETTERS = re.compile(rb"[A-Za-z]{8}")
_FIXED = {"level": frozenset(("informational", "low", "medium", "high", "critical")),
          "verdict": frozenset(("tp", "fp", "unknown")),
          "kind": frozenset(("review-export",)), "deck": frozenset(("fengarde-labeller-v1",))}
_FILE_NAMES = frozenset(("alerts.jsonl", "labels.jsonl"))
_CLOCK = r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d"
_MONTH = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_IN_TEXT = re.compile(
    rf"(?<![\w.+/-])(?:(?:19|20)\d\d-(?:0\d|1[0-2])-[0-3]\d[T ]{_CLOCK}(?:[.,]\d{{1,9}})?(?:Z|[ ]?[+-]\d\d:?\d\d)?"
    rf"|[0-3]\d/(?:{_MONTH})/(?:19|20)\d\d:{_CLOCK}(?: [+-]\d{{4}})?|(?:{_MONTH}) [ 0-3]\d {_CLOCK})(?![\w+/-])"
    rf"|(?<=\bport[ =:])(?P<port>\d{{1,5}})(?![\w.+/-])")
# "<34>Dec 24 21:30:04 host sshd[4021]:", the date already taken out
_PROCESS = re.compile(rf"\A((?:<\d{{1,3}}>)?(?:{MARK}\s+)?(?:[^\s\[\]]+\s+)?[A-Za-z{MARK}][\w./{MARK}-]*\[)([1-9]\d{{0,6}})(?=\]:)")


@functools.lru_cache(maxsize=1)
def _schema_keys() -> frozenset[str]:
    """Every key of the event schema and of the review record."""
    keys: set[str] = set(_RECORD_KEYS)

    def walk(node: object) -> None:
        if isinstance(node, dict):
            props = node.get("properties")
            keys.update(props if isinstance(props, dict) else ())
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(json.loads((CONTRACTS / "ocsf-event.schema.json").read_text(encoding="utf-8")))
    return frozenset(keys)


@functools.lru_cache(maxsize=1)
def _rule_texts() -> frozenset[str]:
    """The ids and titles of the committed rules."""
    out: set[str] = set()
    for path in (CONTRACTS / "rules").glob("**/*.yml"):
        for m in re.finditer(r"(?m)^(?:id|title):[ \t]*(.+?)[ \t]*$", path.read_text(encoding="utf-8")):
            out.add(m[1].strip("\"'"))
    return frozenset(out)


class _Ours(Verifier):
    """Takes out what the scrub wrote and the numbers named above, by their form: publish does not know the run."""

    def __init__(self, ours: re.Pattern) -> None:
        super().__init__()
        self._ours = ours

    def blank(self, text: str) -> str:
        text = _IN_TEXT.sub(_known_number, self._ours.sub(MARK, text.replace(MARK, "\u25a1")))
        return _PROCESS.sub(lambda m: m[1] + (MARK if int(m[2]) <= _PID[1] else m[2]), text)


def _known_number(m: re.Match) -> str:
    return m[0] if m["port"] and int(m["port"]) > _PORT[1] else MARK


# ----------------------------------------------------------------- answers -----
class Answers:
    """What a person said about each word, as it is written ("Mark" and "mark" are two words)."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self.of: dict[str, str] = {}
        if path is not None and path.exists():
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    word, answer = rec["word"], rec["answer"]
                except (ValueError, KeyError, TypeError):
                    word = answer = None
                if not isinstance(word, str) or not word or answer not in (ACCEPT, REPLACE):
                    raise ValueError(f"{path}:{n}: not an answer about a word; correct or remove that line by hand")
                self.of[word] = answer

    def add(self, word: str, answer: str) -> None:
        """Written at once, so that stopping half way keeps the answers given so far."""
        if answer not in (ACCEPT, REPLACE) or not word:
            raise ValueError("an answer is about one word: accept or replace")
        self.of[word] = answer
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"word": word, "answer": answer}) + "\n")


@dataclasses.dataclass
class Found:
    """One unknown word: how often it is there and the first places, each with the text around it."""
    count: int = 0
    places: list[tuple[str, str]] = dataclasses.field(default_factory=list)


class UnknownWords(ValueError):
    """Words nobody has answered for (``left`` empty), or that cannot be replaced where they stand (``left``)."""

    def __init__(self, found: dict[str, Found], left: dict[str, Found]) -> None:
        super().__init__(f"{len(found)} unknown word(s), {len(left)} that cannot be replaced")
        self.found, self.left = found, left


# ------------------------------------------------------------------- check -----
def _place(path: str) -> tuple[bool, str]:
    """(in an event, the path from there): "$.contributing_events[0].siem.score" is (True, "siem.score")."""
    m = re.match(r"\$\.contributing_events\[\d+\]\.", path)
    return (True, path[m.end():]) if m else (False, path[2:])


def _is_number_of_ours(value: object, path: str) -> bool:
    in_event, place = _place(path)
    between = (_EVENT_NUMBERS if in_event else _RECORD_NUMBERS).get(place)
    return between is not None and isinstance(value, int) and between[0] <= value <= between[1]


def _is_id(text: str, path: str) -> bool:
    """An id at the place of one. Digits only (a card number) or letters written as hex are none."""
    in_event, place = _place(path)
    if re.sub(r"\[\d+\]\Z", "", place) not in (_EVENT_IDS if in_event else _RECORD_IDS) or not _ID.fullmatch(text):
        return False
    digits = text.replace("-", "")
    plain = bytes.fromhex(digits)
    core = plain.strip(b"\0\xff \r\n\t")
    return not (digits.isdigit() or _LETTERS.search(plain) or (core and all(32 <= b < 127 for b in core)))


def _walk(node: object, visit: Callable[[str, str], str], path: str = "$", key: str = "") -> object:
    """The node with ``visit(text, path)`` in place of every key and value that has to be read."""
    keys = _schema_keys()
    if isinstance(node, dict):
        return {(k if k in keys else visit(k, path + A_KEY)):
                _walk(v, visit, f"{path}.{k}" if k in keys or re.fullmatch(r"\w{1,40}", k) else f"{path}.?", k)
                for k, v in node.items()}
    if isinstance(node, list):
        return [_walk(v, visit, f"{path}[{i}]", key) for i, v in enumerate(node)]
    if node is None or isinstance(node, bool):
        return node
    if isinstance(node, (int, float)):
        if _is_number_of_ours(node, path):
            return node
        text = str(node)
        new = visit(text, path)
        return node if new == text else new
    text = str(node)
    if _is_id(text, path):
        return text
    if path == f"$.{key}" and (text in _FIXED.get(key, ()) or key in ("rule_id", "rule_title") and text in _rule_texts()):
        return text
    return visit(text, path)


def _around(text: str, word: str) -> str:
    at = max(text.find(word), 0)
    lo, hi = max(at - AROUND, 0), at + len(word) + AROUND
    return ("..." if lo else "") + text[lo:hi] + ("..." if hi < len(text) else "")


def shown(text: str) -> str:
    """Log text is written by others: nothing in it may steer the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


class WordCheck:
    def __init__(self, answers: Answers, ours: re.Pattern) -> None:
        self.answers = answers
        self._ours = ours
        self._public = PublicWords(_Ours(ours))
        self._secret = secrets.token_bytes(32)      # one word, one pseudonym, in this run only

    def _find(self, files: list[tuple[str, list[dict]]], skip: Iterable[str]) -> dict[str, Found]:
        found: dict[str, Found] = {}
        passed = set(skip)

        def note(words: Iterable[str], place: str, text: str) -> None:
            for w in words:
                if w not in passed:
                    f = found.setdefault(w, Found())
                    f.count += 1
                    if len(f.places) < PLACES:
                        f.places.append((place, _around(text, w)))

        for name, records in files:
            if name not in _FILE_NAMES:
                note(self._public.unknown(name), "the name of a file", name)
            for n, record in enumerate(records, 1):
                texts: list[str] = []
                names: list[str] = []

                def visit(text: str, path: str) -> str:
                    note(self._public.unknown(text), f"{name}:{n} {path}", text)
                    (names if path.endswith(A_KEY) else texts).append(text)
                    return text

                _walk(record, visit)
                for row in [*_spelled(texts), *_spelled(names)]:    # a name with one letter in each field
                    note([row], f"{name}:{n} one sign in each of several fields", row)
        # a word before the value it is part of: once "anna" is replaced, "svc-anna" need not be asked
        return dict(sorted(found.items(), key=lambda kv: not kv[0].isalnum()))

    def replaced(self, text: str) -> str:
        """The text with every word that is to be replaced as a pseudonym."""
        words = sorted((w for w, a in self.answers.of.items() if a == REPLACE), key=len, reverse=True)
        if not words:
            return text
        rx = re.compile(r"(?<![^\W_])(?:" + "|".join(map(re.escape, words)) + r")(?![^\W_])")

        def pseudonym(m: re.Match) -> str:
            return "word-" + hmac.new(self._secret, m[0].encode("utf-8"), hashlib.sha256).hexdigest()[:8]

        plain, out, at = unicodedata.normalize("NFC", text), "", 0
        for m in [*self._ours.finditer(plain), None]:       # never inside a pseudonym
            out += rx.sub(pseudonym, plain[at:m.start() if m else len(plain)]) + (m[0] if m else "")
            at = m.end() if m else at
        return text if out == plain else out

    def _written(self, files: list[tuple[str, list[dict]]]) -> list[tuple[str, list[dict]]]:
        out = []
        for name, records in files:
            new = [_walk(r, lambda text, _path: self.replaced(text)) for r in records]
            out.append((name, [r for r in new if isinstance(r, dict)]))     # _walk keeps a dict a dict
        return out

    def unanswered(self, files: list[tuple[str, list[dict]]]) -> dict[str, Found]:
        """The words nobody has answered for. "svc-zedmann" is answered once "zedmann" is replaced; what
        that leaves of it is judged like any other word."""
        found = self._find(files, self.answers.of)
        open_ = {w: f for w, f in found.items() if self.replaced(w) == w}
        if len(open_) < len(found):
            rest = self._find(self._written(files), [*self.answers.of, *found])
            open_.update((w, f) for w, f in rest.items() if self.replaced(w) == w)
        return open_

    def apply(self, files: list[tuple[str, list[dict]]]) -> list[tuple[str, list[dict]]]:
        """The records with the words replaced. Raises UnknownWords unless every word that is left was accepted."""
        found = self.unanswered(files)
        if found:
            raise UnknownWords(found, {})
        out = self._written(files)
        left = self._find(out, (w for w, a in self.answers.of.items() if a == ACCEPT))
        if left:
            raise UnknownWords({}, left)
        return out


# ---------------------------------------------------------------- the person ----
def render(found: dict[str, Found]) -> list[str]:
    lines = []
    for word, f in found.items():
        lines.append(f"  {shown(word)}  ({f.count}x)")
        lines += [f"      {shown(place)}: {shown(text)}" for place, text in f.places]
    return lines


QUIET_S = 0.3       # a paste arrives in pieces; so long without one, and it is over


def _forget_typed_ahead() -> None:
    """Drop what was typed or pasted before the question was on the screen, and wait until nothing more
    arrives: each word gets its own answer."""
    try:
        import select
        import termios
    except ImportError:
        import msvcrt
        quiet_from = time.monotonic()
        while time.monotonic() - quiet_from < QUIET_S:
            while msvcrt.kbhit():       # type: ignore[attr-defined]
                msvcrt.getwch()         # type: ignore[attr-defined]
                quiet_from = time.monotonic()
            time.sleep(0.01)
        return
    fd = sys.stdin.fileno()
    try:
        termios.tcflush(fd, termios.TCIFLUSH)
        while select.select([fd], [], [], QUIET_S)[0]:
            termios.tcflush(fd, termios.TCIFLUSH)
            time.sleep(0.01)
    except termios.error:       # the terminal is gone: the question reads the end of the input
        pass


def ask_at_terminal(question: str) -> str:
    _forget_typed_ahead()
    return input(question)


def review(check: WordCheck, found: dict[str, Found], ask: Callable[[str], str] = ask_at_terminal) -> bool:
    """Ask about one word after the other. True when all have an answer."""
    for n, (word, f) in enumerate(found.items(), 1):
        if check.replaced(word) != word:
            continue            # a word in it is replaced already
        print(f"\n[{n} of {len(found)}]")
        print("\n".join(render({word: f})))
        while True:
            try:
                answer = ask("  a = harmless, keep it   r = replace it   q = stop here: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "q"
            if answer == "q":
                return False
            if answer in ("a", "r"):
                check.answers.add(word, ACCEPT if answer == "a" else REPLACE)
                break
    return True
