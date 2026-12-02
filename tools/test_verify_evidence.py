"""Tests for the offline evidence verifier (tools/verify_evidence.py, roadmap R3).

    python tools/test_verify_evidence.py

- the committed sample package (fixtures/evidence/sample-evidence-package.json,
  exported by `fengarde-demo --evidence-out`) passes, exit 0;
- changing ONE byte inside a block's content fails, exit 1, naming that block;
- an edited chain head, a dropped block and a swapped block order each fail;
- an unreadable file or invalid JSON exits 2;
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


def run(*paths: Path) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = verify_evidence.main([str(p) for p in paths])
    return code, out.getvalue()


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

    if failed:
        print(f"[FAIL] verify_evidence: {len(failed)} check(s) failed: {failed}")
        return 1
    print("[OK] verify_evidence: sample passes, one-byte tamper and chain edits fail naming the block, stdlib only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
