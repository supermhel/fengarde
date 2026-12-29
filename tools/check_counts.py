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

A measured claim (MEASURED_ROWS) is different: its rule count belongs to a run, not to the
repo. It must equal the count in the raw file that the row records (`recorded.output`: `rules` of
each zero-infra run, `rules_loaded` of each WS-4 container of a live run), so
nobody can type the new count without a new run. While the row is PASS, that count must also
equal the repo's; after a rule was added the row is measured again or set to INSUFFICIENT.
The site shows such a row's own count, so its entry on the claims page is left out of the
site sweep.
"""
from __future__ import annotations

import argparse
import html
import json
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
# Rows of docs/claims.yml that state how many rules a throughput run was measured with. The raw file named in
# `recorded.output` holds the count (`rules` in its WS-4 results).
MEASURED_ROWS = ("perf-zero-infra", "perf-live")
# "60 rules", "60 detection rules" and "60-rule set" all name the count of the measured set.
MEASURED_COUNT = r"(?i)\b(\d+)(?: (?:detection )?rules|-rule)\b"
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
        for rid in MEASURED_ROWS:  # checked against its raw file by measured_errors(), not against the repo
            text = re.sub(rf'(?s)<article\b[^>]*\bid="{re.escape(rid)}".*?</article>', " ", text)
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


def raw_rule_counts(path: Path) -> set[int]:
    """The rule counts a raw file recorded: per run (zero-infra) or per WS-4 container (live); empty when none."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return set()
    found = [(data.get("runs"), "rules")]
    context = data.get("context")
    start = context.get("start") if isinstance(context, dict) else None
    if isinstance(start, dict):
        found.append((start.get("ws4"), "rules_loaded"))
    return {int(r[key]) for rows, key in found for r in rows or [] if isinstance(r, dict) and key in r}


def measured_errors(root: Path, repo_rules: int) -> list[str]:
    """Each MEASURED_ROWS claim names the rule count of its raw file, and a PASS one the repo's as well."""
    register = REGISTER.as_posix()
    data = yaml.safe_load((root / REGISTER).read_text(encoding="utf-8")) or {}
    rows = {r.get("id"): r for r in data.get("claims") or [] if isinstance(r, dict)}
    errors: list[str] = []
    for rid in MEASURED_ROWS:
        row, where = rows.get(rid), f"{register}, row '{rid}'"
        if row is None:
            errors.append(f"{where}: missing (renamed? update MEASURED_ROWS in tools/check_counts.py)")
            continue
        rec = row.get("recorded") or {}
        raw = str(rec.get("output"))
        try:
            counts = raw_rule_counts(root / raw)
        except (OSError, ValueError) as e:
            errors.append(f"{where}: cannot read the rule count from its raw file {raw}: {e}")
            continue
        if len(counts) != 1:
            errors.append(f"{where}: its raw file {raw} must hold one rule count, found {sorted(counts)}")
            continue
        measured = counts.pop()
        again = (f"run `{rec.get('cmd')}` again (new file name after --out), record it in benchmark/loadtest.md and "
                 f"take the claim, its table in {row.get('source')} and 'recorded' from that run")
        for field in ("claim", "quote"):
            named = sorted({int(n) for n in re.findall(MEASURED_COUNT, str(row.get(field)))})
            if named != [measured]:
                errors.append(f"{where}: its {field} names {named or 'no'} rules, but {raw} was measured with "
                              f"{measured}. Do not type the count: {again}")
        stray = {int(n) for v in row.values() for n in re.findall(README_SWEEP[0][0], str(v))} - {measured}
        if stray:  # the claims page entry is not swept, so its other texts are checked here
            errors.append(f"{where}: mentions {sorted(stray)} rules, {raw} was measured with {measured} (write an "
                          "older build as '46-rule build')")
        if row.get("status") == "PASS" and measured != repo_rules:
            errors.append(f"{where}: PASS with a run on {measured} rules, the repo has {repo_rules}. Either {again}; "
                          f"or set the row to INSUFFICIENT and leave its {measured} as it is")
    return errors


def check(root: Path) -> tuple[list[str], list[str]]:
    """Returns (report lines, errors)."""
    t = truth(root)
    files = site_files(root)
    texts = {p.relative_to(root).as_posix(): site_text(p) for p in files}
    site = "\n".join(texts.values())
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
            wrong = [f"{v} in {name}" for name, text in texts.items()
                     for v in sorted(set(page_values(text)[metric])) if v != t[metric]]
            errors.append(f"{SITE}: {metric} mentions {distinct}, expected {want} ({', '.join(wrong)})")

    errors.extend(measured_errors(root, t["rules"]))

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
