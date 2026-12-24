"""Does the official OCSF validator agree with ours? (S6b, WP4 of docs/design/proposals/2026-12-ocsf-conformance.md)

tools/test_ocsf_strict.py is our own reading of OCSF, so a bug in it would be invisible to itself. This tool sends the
same events to a running github.com/ocsf/ocsf-server (POST /api/v2/validate) and compares the two verdicts error by
error: kind and attribute path. It fails when they differ on any event.

    python tools/ocsf_server_crosscheck.py --write-schema FILE     # the vendored schema in the form the server loads
    python tools/ocsf_server_crosscheck.py --url http://127.0.0.1:8080 [--out report.json] [--require-zero]

.github/workflows/ocsf-server-crosscheck.yml builds the server, starts it on that file and runs the second command.
What is sent:

  * every corpus event as it is emitted, against the class it says it is in;
  * every event the WP0 table moves, once more with the class, category and type numbers of the class it belongs in, so
    the server also judges what the count gate counts there;
  * every fault tools/test_ocsf_strict.py plants, so kinds of error that no event has today are compared too, and what
    it documents as accepted by both.

Intended differences, not reported: ``activity_name_missing`` (WP0 table; the server accepts 99 without a name) and
``constraint_null`` (the server accepts a null where one of several attributes is needed) are our rules; and the server
only warns about an older metadata.version, which we count as an error. Whether an event has the class and activity that
the WP0 table gives it is not asked here: the server does not know that table.

While the events are not valid (count mode) the server's errors do not fail the job. ``--require-zero`` makes them
fail; WP7 turns it on. Both sides read the same vendored schema, so this proves nothing about the schema file itself:
that is what its sha256 is for.
"""
from __future__ import annotations

import argparse
import collections
import http.client
import json
import sys
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_ocsf_strict as strict  # noqa: E402

#: the server's error names -> ours. A name that is not here is a disagreement, never skipped.
SERVER_KINDS = {
    "attribute_required_missing": "required_missing",
    "attribute_unknown": "unknown_attribute",
    "attribute_enum_value_unknown": "enum_violation",
    "attribute_enum_array_value_unknown": "enum_violation",
    "attribute_wrong_type": "type_mismatch",
    "attribute_value_exceeds_range": "value_out_of_range",
    "attribute_value_exceeds_super_type_range": "value_out_of_range",
    "attribute_value_exceeds_max_len": "value_too_long",
    "attribute_value_exceeds_super_type_max_len": "value_too_long",
    "attribute_value_not_in_type_values": "value_not_allowed",
    "attribute_value_not_in_super_type_values": "value_not_allowed",
    "constraint_failed": "constraint_failed",
    "profile_unknown": "profile_unknown",
    "class_uid_unknown": "class_unknown",
    "type_uid_incorrect": "type_uid_mismatch",
    "version_incompatible_initial_development": "version_mismatch",
    "version_incompatible_prerelease": "version_mismatch",
    "version_incompatible_later": "version_mismatch",
}
OURS_ONLY = {"activity_name_missing", "constraint_null", "recommended_missing"}
#: the server filters profile attributes out before it looks, so to it an undeclared one is simply unknown
SAME_TO_SERVER = {"profile_undeclared": "unknown_attribute"}

Verdict = set[tuple[str, str]]              # {(kind, attribute path)}
Case = tuple[str, str, dict]                # (what it is, source, event)
Post = Callable[[dict], dict]               # event -> the server's answer


def our_verdict(checker: strict.Checker, event: dict) -> Verdict:
    return {(SAME_TO_SERVER.get(p.kind, p.kind), p.path) for p in checker.check(event) if p.kind not in OURS_ONLY}


def server_verdict(answer: dict) -> Verdict:
    if not isinstance(answer.get("errors"), list) or not isinstance(answer.get("warnings"), list):
        raise ValueError(f"not a validation answer: {str(answer)[:200]}")
    out = set()
    for e in answer["errors"]:
        kind = SERVER_KINDS.get(e["error"], f"server: {e['error']}")
        path = e.get("attribute_path", "event")
        out.add((kind, "metadata.profiles" if kind == "profile_unknown" else path))
    if any(w["warning"] == "version_earlier" for w in answer["warnings"]):
        out.add(("version_mismatch", "metadata.version"))
    return out


def cases(events: strict.Events, checker: strict.Checker, targets: strict.Targets) -> list[Case]:
    out: list[Case] = [("as emitted", source, strict.as_json(ev)) for source, ev in events]
    for source, ev in events:
        target = strict.target_uid(source, ev, targets)
        if target is not None and target != ev["class_uid"]:
            out.append(("in its WP0 class", source, {
                **strict.as_json(ev), "class_uid": target, "category_uid": checker.classes[target]["category_uid"],
                "type_uid": target * 100 + ev["activity_id"]}))
    for what, source, class_uid, edit, _expected in strict.FAULTS:
        out.append((f"fault: {what}", source, strict.as_json(strict.plant(events, source, class_uid, edit)[1])))
    for what, source, class_uid, edit in strict.ACCEPTED:
        out.append((f"accepted: {what}", source, strict.as_json(strict.plant(events, source, class_uid, edit)[1])))
    return out


def crosscheck(todo: list[Case], checker: strict.Checker, post: Post) -> dict:
    """The comparison as a report; ``disagreements`` is empty when both validators say the same about every case."""
    sent: collections.Counter = collections.Counter()
    errors: dict = collections.defaultdict(collections.Counter)
    invalid = 0
    disagreements = []
    for what, source, event in todo:
        ours = our_verdict(checker, event)
        try:
            theirs = server_verdict(post(event))
        except (ValueError, KeyError, TypeError) as exc:
            theirs = {(f"no verdict: {exc}", "")}
        sent[what.split(":")[0]] += 1
        if what == "as emitted":
            invalid += bool(theirs)
            errors[source].update(k for k, _ in theirs)
        if ours != theirs:
            disagreements.append({"case": what, "source": source, "only_ours": sorted(ours - theirs),
                                  "only_server": sorted(theirs - ours), "event": event})
    return {"sent": dict(sent), "agree": len(todo) - len(disagreements), "of": len(todo),
            "corpus_events_with_server_errors": invalid,
            "server_errors_as_emitted": {s: dict(sorted(c.items())) for s, c in sorted(errors.items())},
            "disagreements": disagreements}


def server_schema(schema: dict, types: dict) -> dict:
    """The vendored subset as ocsf-server 4 wants it: marked as a browser-mode compile, data types in the dictionary."""
    return {**{k: v for k, v in schema.items() if k != "_subset"}, "browser_mode?": True, "categories": {},
            "dictionary": {"types": {"attributes": types}}}


def http_client(url: str) -> tuple[Callable[[], str], Post]:
    """(version, post) for the server at ``url``, over one kept connection."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError(f"--url must be http://HOST:PORT, got {url!r}")
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=60)

    def call(method: str, path: str, body: str | None = None) -> dict:
        try:
            conn.request(method, path, body, {"Content-Type": "application/json"} if body else {})
            resp = conn.getresponse()
            raw = resp.read()
        except (OSError, http.client.HTTPException):
            conn.close()    # the next call opens a new connection
            raise
        if resp.status != 200:
            raise ValueError(f"{method} {path} answered {resp.status}: {raw[:200]!r}")
        return json.loads(raw)

    return (lambda: call("GET", "/api/version")["version"]), (lambda event: call("POST", "/api/v2/validate", json.dumps(event)))


def wait_for(version: Callable[[], str], seconds: float) -> str:
    end = time.monotonic() + seconds
    while True:
        try:
            return version()
        except (OSError, http.client.HTTPException):
            if time.monotonic() > end:
                raise
            time.sleep(1)


def run(url: str, out: Path | None = None, require_zero: bool = False, wait: float = 90, todo: list[Case] | None = None) -> int:
    schema, types = strict.load_schema()
    checker = strict.Checker(schema, types)
    if todo is None:
        todo = cases(strict.profile_test.emitted_events(), checker, strict.wp0_targets(strict.wp0_rows()))
    version, post = http_client(url)
    serves = wait_for(version, wait)
    if serves != checker.version:
        print(f"[FAIL] the server runs schema {serves}, the vendored one is {checker.version}")
        return 1
    report = {"schema_version": serves, **crosscheck(todo, checker, post)}
    if out:
        out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for source, kinds in report["server_errors_as_emitted"].items():
        print(f"      {source}: {sum(kinds.values())} server errors {kinds}")
    for d in report["disagreements"][:20]:
        print(f"      DISAGREE {d['source']} ({d['case']}): only ours {d['only_ours']}, only the server {d['only_server']}")
    failed = False
    if report["disagreements"]:
        print(f"[FAIL] ocsf-server and tools/test_ocsf_strict.py disagree on {len(report['disagreements'])} of {report['of']} cases")
        failed = True
    else:
        print(f"[OK] ocsf-server and tools/test_ocsf_strict.py agree on all {report['of']} cases {report['sent']}")
    invalid = report["corpus_events_with_server_errors"]
    line = f"the server finds errors in {invalid} of {report['sent'].get('as emitted', 0)} corpus events"
    if require_zero and invalid:
        print(f"[FAIL] {line}")
        failed = True
    else:
        print(f"      {line}" + ("" if require_zero or not invalid else " (count mode: not a failure)"))
    return int(failed)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])    # type: ignore[union-attr]
    ap.add_argument("--write-schema", type=Path, metavar="FILE")
    ap.add_argument("--url")
    ap.add_argument("--out", type=Path, help="write the report here (JSON)")
    ap.add_argument("--require-zero", action="store_true", help="fail when the server finds any error in a corpus event")
    args = ap.parse_args(argv)
    if not args.write_schema and not args.url:
        ap.error("give --write-schema or --url")
    if args.write_schema:
        args.write_schema.write_text(json.dumps(server_schema(*strict.load_schema())), encoding="utf-8")
        print(f"[OK] wrote {args.write_schema}")
    return run(args.url, args.out, args.require_zero) if args.url else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
