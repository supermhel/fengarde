"""Flake policy guard: a quarantined flake carries an owner, evidence and an expiry, and does not outlive it.

The register is ``.github/flaky-quarantine.yml`` (see its header and docs/guides/ci-gates.md). A red CI job that
everybody "knows about" is how a pipeline learns to ignore red; this check keeps every known flake named, owned and
dated, and fails the fast tier when an entry is incomplete, open longer than MAX_DAYS, or past its expiry.

Run: python tools/check_flaky_quarantine.py [--today YYYY-MM-DD] [--file PATH]
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / ".github" / "flaky-quarantine.yml"
MAX_DAYS = 14
FIELDS = ("id", "owner", "opened", "expires", "symptom", "evidence", "tracking")


def _date(value) -> dt.date | None:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        return None


def problems(doc, today: dt.date) -> list[str]:
    """Every reason the register is not acceptable on ``today`` (an empty list means it is)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("quarantine"), list):
        return ["the register must be a mapping with a 'quarantine' list (an empty list when nothing is quarantined)"]
    out: list[str] = []
    seen: set[object] = set()
    for i, entry in enumerate(doc["quarantine"]):
        where = f"entry {i}"
        if not isinstance(entry, dict):
            out.append(f"{where}: not a mapping")
            continue
        where = f"entry {i} ({entry.get('id', '?')})"
        for field in FIELDS:
            if not str(entry.get(field) or "").strip():
                out.append(f"{where}: '{field}' is missing or empty")
        if entry.get("id") in seen:
            out.append(f"{where}: duplicate id")
        seen.add(entry.get("id"))
        opened, expires = _date(entry.get("opened")), _date(entry.get("expires"))
        if entry.get("opened") and opened is None:
            out.append(f"{where}: opened {entry.get('opened')!r} is not YYYY-MM-DD")
        if entry.get("expires") and expires is None:
            out.append(f"{where}: expires {entry.get('expires')!r} is not YYYY-MM-DD")
        if opened and expires:
            if expires < opened:
                out.append(f"{where}: expires before it was opened")
            elif (expires - opened).days > MAX_DAYS:
                out.append(f"{where}: quarantined for {(expires - opened).days} days; the limit is {MAX_DAYS}")
            if today > expires:
                out.append(f"{where}: EXPIRED on {expires} (owner {entry.get('owner')}): fix the flake, renew the "
                           "entry with a new reason, or delete the test")
            if opened > today:
                out.append(f"{where}: opened in the future ({opened})")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    ap.add_argument("--file", type=Path, default=REGISTER)
    args = ap.parse_args(argv)
    try:
        doc = yaml.safe_load(args.file.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        print(f"[FAIL] flaky quarantine: cannot read {args.file}: {exc}")
        return 1
    found = problems(doc, args.today)
    if found:
        print(f"[FAIL] flaky quarantine: {len(found)} problem(s) in {args.file.name}")
        for p in found:
            print("   -", p)
        return 1
    n = len(doc["quarantine"])
    print(f"[OK] flaky quarantine: {n} entr{'y' if n == 1 else 'ies'}, each owned, evidenced and inside its expiry")
    return 0


if __name__ == "__main__":
    sys.exit(main())
