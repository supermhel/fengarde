"""The scrape targets infra/prometheus.yml lists, read by a YAML parse (CI audit 2026-12-16, #339 review).

container-smoke's wait step (ci.yml) and tools/console_e2e/prom.mjs both need the targets. Each used to find them
with its own line pattern, and every pattern missed some valid YAML: first a trailing comment, then (reported by
kubbsdev) a single-quoted target and a flow list (``targets: ['a:1']``). Both now ask this helper, so any form YAML
accepts counts. tools/test_prometheus_target_count.py checks the helper on those forms and that both callers use it.

Usage:
  python tools/prom_targets.py [--count] [path]   # JSON list of "host:port" strings, or with --count just the number

Exits 1 when the file lists no targets or a target is not a "host:port" string: a wait for zero targets passes
at once, so an empty or malformed list must stop the job, not wave it through.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "infra" / "prometheus.yml"
# host:port, where host is a DNS name, an IPv4 literal (10.0.0.5) or a bracketed IPv6 literal ([::1]).
_TARGET = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9A-Fa-f:.]+\]):(\d{1,5})")


def targets(text: str) -> list[str]:
    """Every static_configs target of every scrape job, in file order. Raises ValueError on a malformed one."""
    doc = yaml.safe_load(text) or {}
    if not isinstance(doc, dict):
        raise ValueError("the file is not a YAML mapping")
    out: list[str] = []
    for job in doc.get("scrape_configs") or []:
        for sc in (job or {}).get("static_configs") or []:
            for t in (sc or {}).get("targets") or []:
                m = _TARGET.fullmatch(t) if isinstance(t, str) else None
                if not m or int(m.group(1)) > 65535:
                    raise ValueError(f"target {t!r} in job {job.get('job_name')!r} is not a host:port string")
                out.append(t)
    return out


def main(argv: list[str]) -> int:
    count = "--count" in argv
    paths = [a for a in argv if a != "--count"]
    path = Path(paths[0]) if paths else DEFAULT
    try:
        found = targets(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"prom_targets: {path}: {exc}", file=sys.stderr)
        return 1
    if not found:
        print(f"prom_targets: {path} lists no scrape targets", file=sys.stderr)
        return 1
    print(len(found) if count else json.dumps(found))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
