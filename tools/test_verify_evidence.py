"""Tests for the offline evidence verifier (tools/verify_evidence.py, roadmap R3).

    python tools/test_verify_evidence.py

- the committed sample package (fixtures/evidence/sample-evidence-package.json,
  exported by `fengarde-demo --evidence-out`) passes, exit 0;
- changing ONE byte inside a block's content fails, exit 1, naming that block;
- an edited chain head, a dropped block and a swapped block order each fail;
- an unreadable file or invalid JSON exits 2; valid JSON that is not an object fails
  with a line (exit 1), not a traceback;
- KNOWN LIMIT, pinned: edits to fields no hash covers (top-level tenant_id,
  primary_alert_id, built_at_ms, provenance, extra top-level keys, extra keys inside
  a block) still PASS. When roadmap S1 covers them, these checks must be flipped;
- the verifier loads no service module beyond evidence_package.py and nothing
  outside the standard library (no bus, store or service config);
- a package freshly exported by `fengarde-demo --evidence-out` passes too, so the
  sample is not a hand-made special case.
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SAMPLE = ROOT / "fixtures" / "evidence" / "sample-evidence-package.json"
sys.path.insert(0, str(HERE))

import verify_evidence  # noqa: E402

failed: list[str] = []


def expect(name: str, ok: bool, detail: object = "") -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {detail}"))
    if not ok:
        failed.append(name)


def run(*paths: Path, flags: tuple = ()) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = verify_evidence.main([*flags, *[str(p) for p in paths]])
    return code, out.getvalue()


COMPLETE_LINE = ("complete: every alert cites at least one event, and every event the alerts "
                 "reference is in the package")


def incomplete_package(**alert_overrides) -> dict:
    """A valid package (chain intact) whose alert references two events it does not hold.
    ``alert_overrides`` replaces alert fields; ``event_ids=None`` drops the key."""
    ep = verify_evidence.load_verifier()
    incident = {"incident_id": "default:ip:203.0.113.9:1", "tenant_id": "default", "member_alert_ids": ["a1"]}
    alert = {"alert_id": "a1", "time": 1, "rule_title": "Port scan", "event_ids": ["ev-1", "gone-2", "gone-3"]}
    alert.update(alert_overrides)
    if alert.get("event_ids", "") is None:
        alert.pop("event_ids")
    events = [{"time": 1, "class_uid": 4001, "siem": {"ingest_id": "ev-1"}}]
    return ep.build_evidence_package(incident, [alert], events, None, now_ms=1, package_id_prefix="test")


def write(tmp: Path, name: str, data: bytes) -> Path:
    path = tmp / name
    path.write_bytes(data)
    return path


def one_byte_tamper(raw: bytes) -> tuple[bytes, str]:
    """Flip one digit inside the first sshd event's content (its source port), and
    return the mutated bytes plus the block_id the failure must name."""
    pkg = json.loads(raw)
    block = next(b for b in pkg["blocks"] if b["type"] == "event")
    port = str(block["content"]["src_endpoint"]["port"])
    needle = f'"port": {port}'.encode()
    at = raw.index(needle)   # first occurrence is inside the first event block (blocks are in chain order)
    digit_at = at + len(needle) - 1
    new_digit = b"1" if raw[digit_at:digit_at + 1] != b"1" else b"2"
    return raw[:digit_at] + new_digit + raw[digit_at + 1:], block["block_id"]


def main() -> int:
    raw = SAMPLE.read_bytes()
    code, out = run(SAMPLE)
    expect("committed sample package passes", code == 0 and out.startswith("PASS"), out)
    expect("PASS output states the limit (no signature or anchor)", "not proof" in out.lower() and "anchor" in out, out)
    expect("PASS output names the unhashed fields", all(f in out for f in ("tenant_id", "built_at_ms", "provenance")), out)
    expect("PASS output names the verifier code that judged the file", "verifier code:" in out
           and "evidence_package.py" in out, out)
    expect("the committed sample is complete (roadmap S11: the port-scan alert cites real event ids)",
           COMPLETE_LINE in out and "INCOMPLETE" not in out, out)

    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)

        mutated, block_id = one_byte_tamper(raw)
        expect("tamper changed exactly one byte", len(mutated) == len(raw)
               and sum(a != b for a, b in zip(raw, mutated)) == 1)
        code, out = run(write(tmp, "tampered.json", mutated))
        expect("one-byte tamper fails with exit 1", code == 1 and out.startswith("FAIL"), out)
        expect("failure names the tampered block", f"'{block_id}'" in out and "content_hash mismatch" in out, out)

        pkg = json.loads(raw)
        pkg["chain"]["head_hash"] = "0" * 64
        code, out = run(write(tmp, "head.json", json.dumps(pkg).encode()))
        expect("edited chain head fails", code == 1 and "chain.head_hash" in out, out)

        pkg = json.loads(raw)
        dropped = pkg["blocks"].pop(3)
        code, out = run(write(tmp, "dropped.json", json.dumps(pkg).encode()))
        expect("dropped block fails", code == 1 and "block_count" in out, (dropped["block_id"], out))

        pkg = json.loads(raw)
        pkg["blocks"][1], pkg["blocks"][2] = pkg["blocks"][2], pkg["blocks"][1]
        code, out = run(write(tmp, "swapped.json", json.dumps(pkg).encode()))
        expect("swapped block order fails naming a block", code == 1 and "prev_hash does not link" in out, out)

        code, out = run(write(tmp, "bad.json", b"{not json"))
        expect("invalid JSON exits 2", code == 2 and "not valid JSON" in out, out)
        code, out = run(tmp / "missing.json")
        expect("missing file exits 2", code == 2 and "cannot read" in out, out)
        code, out = run(SAMPLE, write(tmp, "t2.json", mutated))
        expect("several files: worst result wins", code == 1 and "PASS" in out and "FAIL" in out, out)

        # Roadmap S11: a package with absent events says so instead of silently verifying.
        inc = write(tmp, "incomplete.json", json.dumps(incomplete_package()).encode())
        code, out = run(inc)
        expect("incomplete package: chain PASS, header says INCOMPLETE, exit 0", code == 0
               and out.startswith("PASS")
               and "(INCOMPLETE: 2 referenced event(s) missing, 0 alert(s) citing no event)" in out, out)
        expect("incomplete package: the missing ids and the alert are named", "gone-2, gone-3" in out
               and "alert a1: 2 missing" in out, out)
        code, out = run(inc, flags=("--require-complete",))
        expect("--require-complete turns an incomplete package into exit 1", code == 1
               and out.startswith("FAIL") and "incomplete" in out, out)
        # S11 review F3: an alert that cites nothing used to read as "complete" with zero evidence.
        for label, ids in (("empty list", []), ("a string", "gone-1"), ("no key", None)):
            bare = write(tmp, f"bare-{label.replace(' ', '-')}.json", json.dumps(incomplete_package(event_ids=ids)).encode())
            code, out = run(bare)
            expect(f"alert with event_ids {label}: PASS but INCOMPLETE, the alert named, never 'complete'",
                   code == 0 and "1 alert(s) citing no event" in out and "alert a1:" in out
                   and "complete: every alert" not in out, out)
            code, out = run(bare, flags=("--require-complete",))
            expect(f"alert with event_ids {label}: --require-complete exits 1", code == 1 and out.startswith("FAIL"), out)
        capped = write(tmp, "capped.json", json.dumps(incomplete_package(
            event_ids=["ev-1"], event_ids_omitted=40)).encode())
        code, out = run(capped, flags=("--require-complete",))
        expect("events left uncited by the per-alert cap fail --require-complete as a cut", code == 1
               and "incident was cut" in out and "up to 40 further contributing event(s)" in out, out)
        code, out = run(capped)
        expect("without the flag a cut package passes its chain, tagged INCOMPLETE and never complete", code == 0
               and "(INCOMPLETE:" in out and "complete: every alert" not in out, out)
        pkg = incomplete_package()
        pkg["missing_events"] = {"count": 0, "event_ids": [], "by_alert": [], "alerts_without_evidence": [],
                                 "uncited_by_cap": 0}
        code, out = run(write(tmp, "hidden.json", json.dumps(pkg).encode()))
        expect("an emptied missing_events field fails (it is recomputed from the chained blocks)", code == 1
               and "missing_events does not match" in out, out)
        code, out = run(SAMPLE, flags=("--require-complete",))
        expect("--require-complete passes a complete package", code == 0, out)
        expect("the sample's early start is a note, not a cut",
               "note: The incident starts 5 s before its earliest listed alert" in out and "incident was cut" not in out, out)

        for label, data in (("list", b"[]"), ("null", b"null"), ("string", b'"pkg"')):
            code, out = run(write(tmp, f"top-{label}.json", data))
            expect(f"top-level JSON {label} fails with a line, no traceback",
                   code == 1 and "must be a JSON object" in out, out)

        # KNOWN LIMIT (review of PR #228): these fields are covered by no hash, so an edit
        # passes. This pins the documented gap; covering them (roadmap S1) must flip it.
        uncovered = {
            "tenant_id": lambda p: p.__setitem__("tenant_id", "other-tenant"),
            "primary_alert_id": lambda p: p.__setitem__("primary_alert_id", "forged"),
            "built_at_ms": lambda p: p.__setitem__("built_at_ms", 1),
            "provenance": lambda p: p.__setitem__("provenance", []),
            "extra top-level key": lambda p: p.__setitem__("note", "added after export"),
            "extra key inside a block": lambda p: p["blocks"][1].__setitem__("note", "added after export"),
        }
        for field, edit in uncovered.items():
            pkg = json.loads(raw)
            edit(pkg)
            code, out = run(write(tmp, "uncovered.json", json.dumps(pkg).encode()))
            expect(f"KNOWN LIMIT: an edit to {field} still passes (not hashed; roadmap S1)", code == 0, out)

        # Standalone: a fresh interpreter, isolated (-I: no PYTHONPATH, no user site),
        # runs the verifier on the sample and reports every non-stdlib module it loaded.
        probe = (
            "import sys, runpy; sys.argv=['fengarde-verify', sys.argv[1]]; code = None\n"
            "try:\n    runpy.run_path(%r, run_name='__main__')\n"
            "except SystemExit as e: code = e.code\n"
            "mods = sorted(m for m in sys.modules if m.split('.')[0] not in sys.stdlib_module_names)\n"
            "print('CODE', code); print('MODS', mods)\n"
        ) % str(HERE / "verify_evidence.py")
        proc = subprocess.run([sys.executable, "-I", "-c", probe, str(SAMPLE)], capture_output=True, text=True,
                              cwd=tmp, timeout=60)
        expect("isolated interpreter: sample passes", "CODE 0" in proc.stdout, proc.stdout + proc.stderr)
        mods_line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("MODS ")), "MODS ?")
        # '__main__' is the probe itself; evidence_package.py is loaded by path and not
        # registered, so anything else here (bus, store, config, yaml) is a leak.
        expect("verifier imports nothing outside the stdlib (no service module, no config)",
               mods_line == "MODS ['__main__']", mods_line)

        # A fresh export from the real one-minute path verifies too.
        fresh = tmp / "fresh.json"
        proc = subprocess.run([sys.executable, str(HERE / "fengarde_demo.py"), "--evidence-out", str(fresh)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        expect("fengarde-demo --evidence-out writes a package", proc.returncode == 0 and fresh.is_file(),
               proc.stdout[-500:] + proc.stderr[-500:])
        if fresh.is_file():
            code, out = run(fresh)
            expect("freshly exported demo package passes", code == 0, out)
            expect("freshly exported demo package is complete (S11 root-cause fix)",
                   COMPLETE_LINE in out, out)
            expect("freshly exported demo package: its early start is a note, not a cut",
                   "note: The incident starts" in out and "incident was cut" not in out, out)

    if failed:
        print(f"[FAIL] verify_evidence: {len(failed)} check(s) failed: {failed}")
        return 1
    print("[OK] verify_evidence: sample passes, chain edits fail naming the block, unhashed metadata is a pinned known limit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
