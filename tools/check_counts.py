"""Count consistency check (roadmap R1): README.md and docs/index.html vs the repo.

    python tools/check_counts.py

Truth is derived, never typed in:
  rules         contracts/rules/*.yml files
  stable/exp.   their `status:` field
  mitre         rules with a non-empty `mitre:` block
  parsers       built-in parsers in services/ws2-normalization/parsers/__init__.py

Every count the README states (and every "<n> rules" / "<n> parsers" mention) must
equal the truth. A README pattern that no longer matches anything also fails, so a
rewording cannot silently switch the check off.

The project page (docs/index.html) is checked too. It may differ from the truth
only by a known exception listed in docs/claims.yml (`count_exception` on a
non-PASS row): every page mention of that metric must then equal exactly the
registered value. Any other number fails; the page showing the true count while
the exception is still registered also fails, so the exception cannot outlive
the fix. Why not report-only: report-only output is read by nobody, and a pinned
exception keeps the known mismatch visible in CLAIMS.md while still catching a
new, different drift on the page. (Owner decision 2026-12-01: no stopgap edit to
the page; the redesign regenerates it.)
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
README = Path("README.md")
PAGE = Path("docs/index.html")
RULES_GLOB = "contracts/rules/*.yml"
PARSER_REGISTRY = Path("services/ws2-normalization/parsers/__init__.py")
REGISTER = Path("docs/claims.yml")

# README: (label, regex, [metric per group]). Each must match at least once.
README_REQUIRED = [
    ("capability row 'Detection rules (N)'", r"\*\*Detection rules \((\d+)\)\*\*", ["rules"]),
    ("stable/experimental split", r"\((\d+) stable; (\d+) experimental", ["stable", "experimental"]),
    ("MITRE share", r"(\d+) of the (\d+) rules carry a MITRE tag", ["mitre", "rules"]),
    ("fire_check MITRE count", r"all (\d+) MITRE-tagged rules", ["mitre"]),
    ("capability row 'Parsers (N)'", r"\*\*Parsers \((\d+)\)\*\*", ["parsers"]),
    ("Try-it page row", r"(\d+) of the (\d+) rules the repo ships today", ["page:rules", "rules"]),
]
# README: every mention of these must equal the truth (catches new stray numbers).
README_SWEEP = [
    (r"(?i)\b(\d+) (?:detection )?rules\b", "rules"),
    (r"(?i)\b(\d+) parsers\b", "parsers"),
    (r"(?i)\b(\d+) MITRE-tagged\b", "mitre"),
]
# Page: every mention, English and German, per metric.
PAGE_PATTERNS = {
    "rules": [
        r"\b(\d+) (?:detection rules|rules|Regeln|Erkennungsregeln)\b",
        r'\["(\d+)",\s*"(?:detection rules|Erkennungsregeln)"\]',
    ],
    "mitre": [r"\b(\d+) MITRE-(?:tagged|markiert)\b"],
    "parsers": [
        r"\b(\d+) (?:parsers|Parser)\b",
        r'\["(\d+)",\s*"(?:parsers to OCSF|Parser nach OCSF)"\]',
    ],
}


def truth(root: Path) -> dict[str, int]:
    rules = sorted((root / "contracts" / "rules").glob("*.yml"))
    stable = experimental = mitre = 0
    for f in rules:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        status = doc.get("status")
        stable += status == "stable"
        experimental += status == "experimental"
        mitre += bool(doc.get("mitre"))
    src = (root / PARSER_REGISTRY).read_text(encoding="utf-8")
    m = re.search(r"_REGISTRY[^=]*=\s*\{.*?for p in \((.*?)\)\s*\}", src, re.S)
    if not m:
        raise ValueError(f"{PARSER_REGISTRY}: built-in _REGISTRY tuple not found")
    parsers = len(re.findall(r"\b\w+Parser\(\)", m.group(1)))
    return {"rules": len(rules), "stable": stable, "experimental": experimental,
            "mitre": mitre, "parsers": parsers}


def exceptions(root: Path) -> dict[tuple[str, str], tuple[int, str]]:
    data = yaml.safe_load((root / REGISTER).read_text(encoding="utf-8")) or {}
    out: dict[tuple[str, str], tuple[int, str]] = {}
    for row in data.get("claims") or []:
        exc = row.get("count_exception") if isinstance(row, dict) else None
        if isinstance(exc, dict) and isinstance(exc.get("metrics"), dict):
            for metric, value in exc["metrics"].items():
                out[(str(exc.get("file")), str(metric))] = (int(value), str(row.get("id")))
    return out


def page_values(html: str) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for metric, pats in PAGE_PATTERNS.items():
        found[metric] = [int(v) for p in pats for v in re.findall(p, html)]
    return found


def check(root: Path) -> tuple[list[str], list[str]]:
    """Returns (report lines, errors)."""
    t = truth(root)
    readme = (root / README).read_text(encoding="utf-8")
    html = (root / PAGE).read_text(encoding="utf-8")
    exc = exceptions(root)
    report = [f"truth: {t['rules']} rules ({t['stable']} stable, {t['experimental']} experimental), "
              f"{t['mitre']} MITRE-tagged, {t['parsers']} parsers"]
    errors: list[str] = []

    # --- page ---------------------------------------------------------------
    page = page_values(html)
    page_effective: dict[str, int] = {}
    for metric, values in page.items():
        key = (PAGE.as_posix(), metric)
        allowed = exc.get(key)
        if not values:
            errors.append(f"{PAGE.as_posix()}: no '{metric}' count found (page reworded? update PAGE_PATTERNS)")
            continue
        distinct = sorted(set(values))
        page_effective[metric] = values[0]
        if distinct == [t[metric]]:
            if allowed:
                errors.append(f"{PAGE.as_posix()}: {metric} now matches the repo ({t[metric]}); remove the stale "
                              f"count_exception from claims row '{allowed[1]}' and update its status")
            report.append(f"page    {metric:8} {values[0]:>4} == {t[metric]:<4} OK")
        elif allowed and distinct == [allowed[0]]:
            report.append(f"page    {metric:8} {values[0]:>4} != {t[metric]:<4} KNOWN (claims row '{allowed[1]}')")
        else:
            want = f"{t[metric]}" + (f" or the registered exception {allowed[0]}" if allowed else "")
            errors.append(f"{PAGE.as_posix()}: {metric} mentions {distinct}, expected {want}")

    # --- README -------------------------------------------------------------
    for label, pat, metrics in README_REQUIRED:
        hits = re.findall(pat, readme)
        if not hits:
            errors.append(f"{README}: {label} not found (reworded? update README_REQUIRED in tools/check_counts.py)")
            continue
        for hit in hits:
            groups = hit if isinstance(hit, tuple) else (hit,)
            for metric, raw in zip(metrics, groups):
                value = int(raw)
                expected: int | None
                if metric.startswith("page:"):
                    expected = page_effective.get(metric.split(":", 1)[1])
                    where = f"what {PAGE.as_posix()} shows"
                else:
                    expected = t[metric]
                    where = "the repo"
                if expected is not None and value != expected:
                    errors.append(f"{README}: {label} says {value} for {metric}, {where} has {expected}")
        report.append(f"readme  {label}: {hits}")
    for pat, metric in README_SWEEP:
        for raw in re.findall(pat, readme):
            if int(raw) != t[metric]:
                errors.append(f"{README}: '{raw} {metric}' mentioned, the repo has {t[metric]}")
    return report, errors


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=root, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    try:
        report, errors = check(args.root)
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"[FAIL] {e}")
        return 1
    for line in report:
        print(line)
    for err in errors:
        print(f"[FAIL] {err}")
    if errors:
        return 1
    print("[OK] README, project page and contracts/rules agree (known page exceptions listed in docs/claims.yml)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
