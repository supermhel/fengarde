"""Controls for tools/check_flaky_quarantine.py: each planted defect in the register must fail the check.

Run: python tools/test_check_flaky_quarantine.py
"""
from __future__ import annotations

import datetime as dt
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_flaky_quarantine as Q  # noqa: E402

FAILS: list[str] = []
TODAY = dt.date(2026, 12, 16)


def good(**over) -> dict:
    e = {"id": "ha-live", "owner": "ws3", "opened": "2026-12-16", "expires": "2026-12-30",
         "symptom": "URLError: timed out", "evidence": "run 49700100100", "tracking": "the fix PR"}
    e.update(over)
    return e


def expect(doc, needle: str | None, label: str) -> None:
    got = Q.problems(doc, TODAY)
    if needle is None:
        if got:
            FAILS.append(f"{label}: expected no problem, got {got}")
    elif not any(needle in p for p in got):
        FAILS.append(f"{label}: expected a problem containing {needle!r}, got {got}")


def main() -> int:
    expect({"quarantine": []}, None, "an empty register")
    expect({"quarantine": [good()]}, None, "a complete entry inside its expiry")
    expect({"quarantine": [good(expires="2026-12-15", opened="2026-12-10")]}, "EXPIRED", "PLANTED expired entry")
    expect({"quarantine": [good(expires="2027-01-30")]}, "the limit is 14", "PLANTED 45-day quarantine")
    for field in Q.FIELDS:
        expect({"quarantine": [good(**{field: ""})]}, f"'{field}' is missing", f"PLANTED empty {field}")
    expect({"quarantine": [good(), good()]}, "duplicate id", "PLANTED duplicate id")
    expect({"quarantine": [good(opened="16.12.2026")]}, "not YYYY-MM-DD", "PLANTED bad date")
    expect({"quarantine": [good(opened="2026-12-20", expires="2026-12-25")]}, "in the future", "PLANTED future open")
    expect({"quarantine": [good(opened="2026-12-16", expires="2026-12-10")]}, "expires before", "PLANTED reversed")
    expect({}, "must be a mapping", "PLANTED missing list")
    expect({"quarantine": "none"}, "must be a mapping", "PLANTED non-list")

    # the real register parses and passes today; the CLI fails on a planted expired file
    if Q.main([]) != 0:
        FAILS.append("the committed register fails the check")
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "q.yml"
        f.write_text("quarantine:\n  - {id: x, owner: o, opened: 2026-11-01, expires: 2026-11-10, symptom: s, "
                     "evidence: e, tracking: t}\n", encoding="utf-8")
        if Q.main(["--file", str(f), "--today", "2026-12-16"]) != 1:
            FAILS.append("the CLI passed an expired entry")

    if FAILS:
        print(f"[FAIL] flaky quarantine check: {len(FAILS)} control(s) failed")
        for msg in FAILS:
            print("   -", msg)
        return 1
    print("[OK] flaky quarantine check: expired, over-long, incomplete, duplicate and malformed entries all fail")
    return 0


if __name__ == "__main__":
    sys.exit(main())
