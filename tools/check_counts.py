"""Count consistency check (roadmap R1): README.md and the project site vs the repo.

    python tools/check_counts.py

Truth is derived, never typed in:
  rules         contracts/rules/*.yml files
  stable/exp.   their `status:` field
  mitre         rules with a non-empty `mitre:` block
  parsers       built-in parsers in services/ws2-normalization/parsers/__init__.py

Every count the README states (and every "<n> rules" / "<n> parsers" mention, in the README
and in the docs pages listed in SWEPT_DOCS) must equal the truth. A README pattern that no longer matches anything also fails, so a
rewording cannot silently switch the check off; likewise a SWEPT_DOCS page must still mention each metric listed for it.

The project site is checked too: every page that carries `data-page=` (docs/index.html
and docs/<page>/index.html, tags stripped, so "<b>58</b> detection rules" counts) plus
docs/site/strings.json, where counts must be placeholders like {rules}, never typed
numbers. tools/build_site.py fills those placeholders from the same truth(), so the
pages are right by construction; this check catches a hand-typed number anywhere on
the site. A known mismatch can be pinned with a `count_exception` (file: site) on a
non-PASS row of docs/claims.yml: every site mention of that metric must then equal
exactly the registered value, any other number fails, and the site showing the true
count while the exception is still registered also fails, so the exception cannot
outlive the fix. (The October page's 46/45/19 exception was removed when the
redesigned site, roadmap P1, started generating its counts.)
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
README = Path("README.md")
SITE = "site"
SITE_STRINGS = Path("docs/site/strings.json")
RULES_GLOB = "contracts/rules/*.yml"
PARSER_REGISTRY = Path("services/ws2-normalization/parsers/__init__.py")
REGISTER = Path("docs/claims.yml")

# The capability table, moved out of the README on 2026-12-22.
CAPABILITIES = Path("docs/guides/capabilities.md")
# Per page: (label, regex, [metric per group]). Each must match at least once on that page.
REQUIRED_PATTERNS = {
    CAPABILITIES: [
        ("capability row 'Detection rules (N)'", r"\*\*Detection rules \((\d+)\)\*\*", ["rules"]),
        ("stable/experimental split", r"\((\d+) stable; (\d+) experimental", ["stable", "experimental"]),
        ("MITRE share", r"(\d+) of the (\d+) rules carry a MITRE tag", ["mitre", "rules"]),
        ("fire_check MITRE count", r"all (\d+) MITRE-tagged rules", ["mitre"]),
        ("capability row 'Parsers (N)'", r"\*\*Parsers \((\d+)\)\*\*", ["parsers"]),
    ],
    README: [("Try-it page row", r"all (\d+) rules the repo ships today", ["page:rules"])],
}
# README and capability page: every mention of these must equal the truth (catches new stray numbers).
README_SWEEP = [
    (r"(?i)\b(\d+) (?:detection )?rules\b", "rules"),
    (r"(?i)\b(\d+) parsers\b", "parsers"),
    (r"(?i)\b(\d+) MITRE-tagged\b", "mitre"),
]
# Docs pages that took README text carrying counts (README shortened 2026-12-16): swept like the README,
# so a count that moved out of the README is still checked. A listed page that is gone fails, and so does one
# that no longer mentions a metric listed for it (a reworded count would otherwise pass the sweep unchecked).
SWEPT_DOCS: dict[Path, tuple[str, ...]] = {Path("docs/design/architecture.md"): ("rules", "parsers")}
# Site: every mention, English and German, per metric.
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


def site_files(root: Path) -> list[Path]:
    pages = [root / "docs" / "index.html"] + sorted((root / "docs").glob("*/index.html"))
    out = [p for p in pages if p.exists() and "data-page=" in p.read_text(encoding="utf-8")]
    if (root / SITE_STRINGS).exists():
        out.append(root / SITE_STRINGS)
    return out


def site_text(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".html":
        text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
        text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return text


def exceptions(root: Path) -> dict[tuple[str, str], tuple[int, str]]:
    data = yaml.safe_load((root / REGISTER).read_text(encoding="utf-8")) or {}
    out: dict[tuple[str, str], tuple[int, str]] = {}
    for row in data.get("claims") or []:
        exc = row.get("count_exception") if isinstance(row, dict) else None
        if isinstance(exc, dict) and isinstance(exc.get("metrics"), dict):
            for metric, value in exc["metrics"].items():
                where = str(exc.get("file"))
                if (where.startswith("docs/") and where.endswith(".html")) or where == SITE_STRINGS.as_posix():
                    where = SITE
                out[(where, str(metric))] = (int(value), str(row.get("id")))
    return out


def page_values(html: str) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for metric, pats in PAGE_PATTERNS.items():
        found[metric] = [int(v) for p in pats for v in re.findall(p, html)]
    return found


def check(root: Path) -> tuple[list[str], list[str]]:
    """Returns (report lines, errors)."""
    t = truth(root)
    files = site_files(root)
    site = "\n".join(site_text(p) for p in files)
    exc = exceptions(root)
    report = [f"truth: {t['rules']} rules ({t['stable']} stable, {t['experimental']} experimental), "
              f"{t['mitre']} MITRE-tagged, {t['parsers']} parsers"]
    errors: list[str] = []

    # --- site ---------------------------------------------------------------
    if not files:
        errors.append("site: no pages with data-page= found under docs/ (site moved? update site_files)")
    report.append(f"site    {len(files)} files: " + ", ".join(p.relative_to(root).as_posix() for p in files))
    page = page_values(site)
    page_effective: dict[str, int] = {}
    for metric, values in page.items():
        key = (SITE, metric)
        allowed = exc.get(key)
        if not values:
            errors.append(f"{SITE}: no '{metric}' count found on any page (reworded? update PAGE_PATTERNS)")
            continue
        distinct = sorted(set(values))
        page_effective[metric] = values[0]
        if distinct == [t[metric]]:
            if allowed:
                errors.append(f"{SITE}: {metric} now matches the repo ({t[metric]}); remove the stale "
                              f"count_exception from claims row '{allowed[1]}' and update its status")
            report.append(f"site    {metric:8} {values[0]:>4} == {t[metric]:<4} OK ({len(values)} mentions)")
        elif allowed and distinct == [allowed[0]]:
            report.append(f"site    {metric:8} {values[0]:>4} != {t[metric]:<4} KNOWN (claims row '{allowed[1]}')")
        else:
            want = f"{t[metric]}" + (f" or the registered exception {allowed[0]}" if allowed else "")
            errors.append(f"{SITE}: {metric} mentions {distinct}, expected {want}")

    # --- README and the capability page -------------------------------------
    for rel, patterns in REQUIRED_PATTERNS.items():
        if not (root / rel).is_file():
            errors.append(f"{rel.as_posix()}: missing (moved? update REQUIRED_PATTERNS in tools/check_counts.py)")
            continue
        text = (root / rel).read_text(encoding="utf-8")
        short = "readme" if rel == README else rel.stem
        for label, pat, metrics in patterns:
            hits = re.findall(pat, text)
            if not hits:
                errors.append(f"{rel.as_posix()}: {label} not found (reworded? update REQUIRED_PATTERNS in "
                              "tools/check_counts.py)")
                continue
            for hit in hits:
                groups = hit if isinstance(hit, tuple) else (hit,)
                for metric, raw in zip(metrics, groups):
                    value = int(raw)
                    expected: int | None
                    if metric.startswith("page:"):
                        expected = page_effective.get(metric.split(":", 1)[1])
                        where = "what the site shows"
                    else:
                        expected = t[metric]
                        where = "the repo"
                    if expected is not None and value != expected:
                        errors.append(f"{rel.as_posix()}: {label} says {value} for {metric}, {where} has {expected}")
            report.append(f"{short}  {label}: {hits}")
        for pat, metric in README_SWEEP:
            for raw in re.findall(pat, text):
                if int(raw) != t[metric]:
                    errors.append(f"{rel.as_posix()}: '{raw} {metric}' mentioned, the repo has {t[metric]}")
    for doc in SWEPT_DOCS:
        if not (root / doc).is_file():
            errors.append(f"{doc.as_posix()}: missing (moved? update SWEPT_DOCS in tools/check_counts.py)")
            continue
        text = (root / doc).read_text(encoding="utf-8")
        seen: set[str] = set()
        for pat, metric in README_SWEEP:
            for raw in re.findall(pat, text):
                seen.add(metric)
                if int(raw) != t[metric]:
                    errors.append(f"{doc.as_posix()}: '{raw} {metric}' mentioned, the repo has {t[metric]}")
        for metric in SWEPT_DOCS[doc]:
            if metric not in seen:
                errors.append(f"{doc.as_posix()}: no '<n> {metric}' mention left (reworded? keep the number, or "
                              "update SWEPT_DOCS in tools/check_counts.py)")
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
    print("[OK] README, project site and contracts/rules agree (known site exceptions listed in docs/claims.yml)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
