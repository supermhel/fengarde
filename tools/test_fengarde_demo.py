"""Tests for the one-minute path (tools/fengarde_demo.py, roadmap R2).

The full chain must pass; skipping ANY one stage must fail, naming that stage;
tampering with the evidence package between build and verify must fail
verification and must stop the NIS2 drafts from being rendered.

    python tools/test_fengarde_demo.py
"""
from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fengarde_demo as demo  # noqa: E402


def quiet_run(**kw) -> dict:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return demo.run_chain(**kw)


def main() -> int:
    failed: list[str] = []

    def expect(name: str, ok: bool, detail: object = "") -> None:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {detail}"))
        if not ok:
            failed.append(name)

    full = quiet_run()
    errs = demo.check(full)
    expect("full chain passes every stage check", errs == [], errs)
    expect("incident carries both tactics", any({"TA0006", "TA0007"} <= set(i.get("tactics") or [])
                                                 for i in full.get("incidents") or []), full.get("incidents"))
    # the demo runs no sealer: the drafts say that the hash chain is intact, and that no seal proves the documents
    expect("German and English drafts rendered from a package with an intact hash chain",
           set(full.get("nis2") or {}) == {"de", "en"}
           and all(d["evidence_chain_intact"] and not d["evidence_verified"] for d in full["nis2"].values()))

    for stage in demo.STAGES:
        errs = demo.check(quiet_run(skip={stage}))
        expect(f"skipping '{stage}' fails, naming it", any(e.startswith(f"[{stage}]") for e in errs), errs)

    tampered = quiet_run(tamper=True)
    errs = demo.check(tampered)
    expect("tampered package fails verification", tampered.get("verified") is False
           and any(e.startswith("[evidence_verify]") for e in errs), tampered.get("verify_failures"))
    expect("no NIS2 draft from a tampered package", "nis2" not in tampered)

    try:
        demo.run_chain(skip={"no-such-stage"})
        expect("unknown stage name is refused", False, "no error raised")
    except ValueError:
        expect("unknown stage name is refused", True)

    total = 6 + len(demo.STAGES)
    print(f"[{'FAIL' if failed else 'OK'}] one-minute path: {total - len(failed)}/{total} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
