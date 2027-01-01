"""docs/guides/running-the-stack.md, "Failed-logon alerts that are not attacks": every statement about the rules is tried
on the real parser, rule files and detector. Not tried here: the rebuild and the copy into the volume (live, 2026-12-25).

    python tools/test_failed_logon_page.py
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
for part in ("services/ws2-normalization", "services", "services/ws4-detection"):
    sys.path.insert(0, str(ROOT / part))

from enrichment import enrich  # noqa: E402
from main import Detector  # noqa: E402
from parsers import _REGISTRY  # noqa: E402

import md_tables  # noqa: E402

PAGE = (ROOT / "docs" / "guides" / "running-the-stack.md").read_text(encoding="utf-8")
SECTION = PAGE.split("## Failed-logon alerts that are not attacks", 1)[1].split("\n## ", 1)[0]
RULES = ROOT / "contracts" / "rules"
BASE = 1_751_500_000_000 // 60_000 * 60_000     # the start of a minute
CLIENT, OTHER = "203.0.113.7", "203.0.113.8"
FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def failure(i: int, at_s: float, ip: str = CLIENT, user: str = "backup") -> dict:
    at = BASE + int(at_s * 1000)
    raw = f"Jun 10 13:55:00 db01 sshd[{2000 + i}]: Failed password for {user} from {ip} port {40000 + i} ssh2"
    event = _REGISTRY["linux_ssh"].parse({"source_type": "linux_ssh", "raw": raw, "meta": {
        "received_at": at, "ingest_id": f"page-{ip}-{user}-{i}", "tenant_id": "default"}})
    assert event is not None
    return enrich(event)


def fired(events: list[dict], rules: Path = RULES, lists: Path | None = None, tenants: Path | None = None) -> dict[str, set[str]]:
    """Rule file name -> the alert ids it raises, through the detector."""
    det = Detector(tenants_dir=tenants, rules_dir=rules, allowlists_dir=lists, plugin_rule_dirs=[])
    out: dict[str, set[str]] = {}
    for event in events:
        for rule in det.process(event)[1]:
            out.setdefault(NAMES[rule.id], set()).add(rule.alert_key(event))
    return out


NAMES = {yaml.safe_load(p.read_text(encoding="utf-8"))["id"]: p.stem for p in RULES.glob("*.yml")}


def the_table() -> None:
    table = next(t for t in md_tables.tables(PAGE) if t.header == ["What happens", "Rule that fires", "Rule id"])
    rows = {r[1].strip("`"): (r[0], r[2].strip("`")) for r in table.rows}
    check(set(rows) == {"common_bruteforce", "common_password_spray_by_source"}, f"rules in the table: {sorted(rows)}")
    for name, (_, rule_id) in rows.items():
        check(NAMES.get(rule_id) == name, f"{name}: the id in the table belongs to {NAMES.get(rule_id)}")
    n, seconds = map(int, re.findall(r"(\d+) or more failures from one address in (\d+) s", rows["common_bruteforce"][0])[0])
    gap = seconds / (n + 1)
    check("common_bruteforce" in fired([failure(i, i * gap) for i in range(n)]), f"{n} failures within {seconds} s raise nothing")
    check(not fired([failure(i, i * gap) for i in range(n - 1)]), f"{n - 1} failures raise an alert already")
    slow = [failure(i, i * (seconds + 1) / (n - 1)) for i in range(n)]
    check(not fired(slow), f"{n} failures in more than {seconds} s raise an alert")
    n, minutes = map(int, re.findall(r"(\d+) or more different accounts fail from one address within (\d+) minutes",
                                     rows["common_password_spray_by_source"][0])[0])
    gap = minutes * 60 / (n + 1)
    many = [failure(i, i * gap, user=f"user{i}") for i in range(n)]
    check(set(fired(many)) == {"common_password_spray_by_source"}, f"{n} accounts within {minutes} minutes: {fired(many)}")
    check(not fired(many[:-1]), f"{n - 1} accounts raise an alert already")
    slow = [failure(i, i * (minutes * 60 + 1) / (n - 1), user=f"user{i}") for i in range(n)]
    check(not fired(slow), f"{n} accounts in more than {minutes} minutes raise an alert")


def once_a_minute() -> None:
    check("repeats once a minute for as long as the client retries" in SECTION, "the sentence about the repeats changed")
    alerts = fired([failure(i, i * 4) for i in range(75)])       # every 4 s for 5 minutes
    check(len(alerts.get("common_bruteforce", ())) == 5 and set(alerts) == {"common_bruteforce"},
          f"5 minutes of retries: {({k: len(v) for k, v in alerts.items()})}, wanted 5 alerts of common_bruteforce alone")


def one_address_left_out() -> None:
    blocks = re.findall(r"```yaml\n(.*?)```", SECTION, re.S)
    check(len(blocks) == 2, f"{len(blocks)} yaml examples")
    selections = re.findall(r"both\*\* selections of the rule \(`(\w+)` and `(\w+)`\)", SECTION)[0]
    with tempfile.TemporaryDirectory() as tmp:
        contracts = Path(tmp)
        shutil.copytree(RULES, contracts / "rules")
        shutil.copytree(ROOT / "contracts" / "allowlists", contracts / "allowlists")
        (contracts / "allowlists" / "known_egress.yml").write_text(blocks[0], encoding="utf-8")

        def edit(name: str) -> None:
            path = contracts / "rules" / f"{name}.yml"
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
            check(set(rule["detection"]) - {"condition"} == set(selections), f"{name}: selections {sorted(rule['detection'])}")
            for selection in selections:
                rule["detection"][selection].update(yaml.safe_load(blocks[1]))
            path.write_text(yaml.safe_dump(rule), encoding="utf-8")

        def now(ip: str) -> set[str]:
            return set(fired([failure(i, i * 4, ip=ip) for i in range(12)], contracts / "rules", contracts / "allowlists"))

        edit("common_bruteforce")
        check(now(CLIENT) == {"common_bruteforce_by_account"}, f"with one file changed the client raises {now(CLIENT)}")
        level = yaml.safe_load((RULES / "common_bruteforce_by_account.yml").read_text(encoding="utf-8"))["level"]
        check(f"raise a {level} alert instead" in SECTION, f"the per-account alert is {level}")
        edit("common_bruteforce_by_account")
        check(not now(CLIENT), f"with both files changed the client still raises {now(CLIENT)}")
        check(now(OTHER) == {"common_bruteforce"}, f"another address raises {now(OTHER)}")


def switched_off_for_a_tenant() -> None:
    check("With `common_bruteforce` off, the per-account rule is off too" in SECTION, "the last sentence changed")
    rule_id = next(k for k, v in NAMES.items() if v == "common_bruteforce")
    two = [failure(i, i * 4, ip=(CLIENT, OTHER)[i % 2]) for i in range(12)]
    with tempfile.TemporaryDirectory() as tmp:
        off, on = Path(tmp) / "off", Path(tmp) / "on"
        off.mkdir()
        on.mkdir()
        (off / "default.yml").write_text(f"disabled_rules:\n  - {rule_id}\n", encoding="utf-8")
        check(set(fired(two, tenants=on)) == {"common_bruteforce_by_account"}, "the per-account rule is silent while on")
        one = [failure(i, i * 4) for i in range(12)]
        check(not fired(two, tenants=off) and not fired(one, tenants=off), "switched off, and one of the two rules fires")


def main() -> int:
    for part in (the_table, once_a_minute, one_address_left_out, switched_off_for_a_tenant):
        part()
    for f in FAILS:
        print("[FAIL]", f)
    if not FAILS:
        print("[OK] failed-logon page: both patterns, the repeats, the left-out address and the switched-off rule behave as written")
    return bool(FAILS)


if __name__ == "__main__":
    sys.exit(main())
