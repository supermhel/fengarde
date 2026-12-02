"""Governance files stay consistent (roadmap R6).

- every owner in .github/CODEOWNERS is listed in MAINTAINERS.md (maintainer or reviewer);
- every non-glob CODEOWNERS path exists, and a catch-all `*` rule comes first
  (GitHub uses the LAST matching rule, so a catch-all placed later would hide
  every specific rule above it);
- GOVERNANCE.md and MAINTAINERS.md relative links resolve;
- GOVERNANCE.md states the single-maintainer merge policy (admin bypass, per-PR
  OK, when it ends), the ladder steps and their criteria, the owner decision
  against paid or swap review, and the `author-verified` convention.

    python tools/test_governance.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def links_resolve(path: Path) -> list[str]:
    errs = []
    for target in re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8")):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        if not (ROOT / target.split("#")[0]).exists():
            errs.append(f"{path.name}: link does not resolve: {target}")
    return errs


def main() -> int:
    errs: list[str] = []
    maintainers = (ROOT / "MAINTAINERS.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"@([A-Za-z0-9-]+)", maintainers))
    rules = []
    for n, line in enumerate((ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        pattern, *owners = line.split()
        rules.append(pattern)
        if not owners:
            errs.append(f"CODEOWNERS:{n}: {pattern} has no owner")
        for owner in owners:
            if owner.lstrip("@") not in listed:
                errs.append(f"CODEOWNERS:{n}: owner {owner} is not in MAINTAINERS.md")
        if not any(ch in pattern for ch in "*?[") and not (ROOT / pattern.lstrip("/")).exists():
            errs.append(f"CODEOWNERS:{n}: path does not exist: {pattern}")
    if "*" in rules and rules[0] != "*":
        errs.append("CODEOWNERS: the catch-all '*' must be the first rule (last match wins)")
    if "*" not in rules:
        errs.append("CODEOWNERS: no catch-all '*' rule")

    gov = (ROOT / "GOVERNANCE.md").read_text(encoding="utf-8")
    for needle in ("admin bypass", "recorded OK", "When this ends", "### 1. First contribution",
                   "### 2. Regular contributor", "### 3. Reviewer", "no paid review", "author-verified",
                   "good first issue", "given before the merge",
                   "not by itself evidence of an OK", "Not applied yet to existing numbers"):
        if needle.lower() not in gov.lower():
            errs.append(f"GOVERNANCE.md: missing {needle!r}")
    errs += links_resolve(ROOT / "GOVERNANCE.md") + links_resolve(ROOT / "MAINTAINERS.md")
    if "GOVERNANCE.md" not in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8"):
        errs.append("CONTRIBUTING.md: does not link GOVERNANCE.md")

    if errs:
        print("[FAIL] governance:", *errs, sep="\n  - ")
        return 1
    print(f"[OK] governance: {len(rules)} CODEOWNERS rules, owners in MAINTAINERS.md, merge policy and ladder stated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
