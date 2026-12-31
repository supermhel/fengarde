"""Gate: one Sentinel of the HA profile is clearly later than the other two, so their votes cannot split three ways.

When the master dies, all three Sentinels lose their connection at the same moment, so with equal
`down-after-milliseconds` they notice within about 0.1 s of each other. If all three stand for election before one
hears another's request, each votes for itself and the next try comes only after 2 x failover-timeout (CI run 51747111449:
47 s). The rule here has two parts. The two early ones have the same value: the second one to notice decides when the failover
starts, so a later value there would slow every failover. The third is later, by a gap that keeps clear of the early ones'
questions: a Sentinel that sees the master down asks its peers again every 1.0 to 1.1 s, and if one early Sentinel is
already down and the third notices just before such a question, both stand and split the two votes left (7000 ms: 8 of
20 kills on a slow disk). infra/redis-sentinel-entrypoint.sh explains it; docs/reports/sentinel-split-vote-2026-12-29.md
has the measurement.

Reads infra/docker-compose.ha.yml and the entrypoint's default as text, and checks that the guide gives existing
installations the same value. `--self-test` proves that it can fail.
"""
from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_ha_restart  # noqa: E402

ASK_MS = (1000, 1100)  # Sentinel's fixed ask period, plus up to one timer tick
CLEAR_MS = 200         # the third Sentinel must notice this long after one question and before the next
ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = "docs/guides/running-the-stack.md"
DEFAULT = re.compile(r"^sentinel down-after-milliseconds .*\$\{REDIS_SENTINEL_DOWN_AFTER_MS:-(\d+)\}", re.M)
# list or map form, with or without quotes around the whole entry, the key or the value
SET = re.compile(r"""^ +(?:- *)?["']?REDIS_SENTINEL_DOWN_AFTER_MS["']? *[=:] *["']?([^\s"'#]+)""")
MENTION = re.compile(r"^[^#\n]*REDIS_SENTINEL_DOWN_AFTER_MS", re.M)
# `docker exec <node> redis-cli -p 26379 ...` or the guide's `ask <node> -p 26379 ...` (Sentinels with a login)
GUIDE_SET = re.compile(r"(?:docker exec|ask) (siem-sentinel-ha-\d) (?:redis-cli )?-p 26379 "
                       r"sentinel set mymaster down-after-milliseconds (\d+)")
NAME = re.compile(r"^    container_name:\s*(\S+)")


def clear_of_questions(gap: int) -> bool:
    k = gap // ASK_MS[0]
    return k >= 1 and k * ASK_MS[1] + CLEAR_MS <= gap <= (k + 1) * ASK_MS[0] - CLEAR_MS


def problems(ha_text: str, entrypoint: str, guide: str) -> list[str]:
    m = DEFAULT.search(entrypoint)
    if not m:
        return ["redis-sentinel-entrypoint.sh: no default for REDIS_SENTINEL_DOWN_AFTER_MS found"]
    values: dict[str, int] = {}
    set_in: list[str] = []
    for service, lines in check_ha_restart.blocks(ha_text).items():
        if not service.startswith("redis-sentinel-"):
            continue
        name = check_ha_restart.field(lines, NAME) or service
        own = check_ha_restart.field(lines, SET)
        raw = own or m.group(1)
        if own:
            set_in.append(name)
            if any("environment: &" in line for line in lines):
                return [f"{service}: sets REDIS_SENTINEL_DOWN_AFTER_MS in a block that other Sentinels share"]
        if not raw.isdigit():
            return [f"{service}: REDIS_SENTINEL_DOWN_AFTER_MS={raw} is not a plain number"]
        values[name] = int(raw)
    if len(values) != 3:
        return [f"expected three Sentinels in docker-compose.ha.yml, found {sorted(values)}"]
    if len(MENTION.findall(ha_text)) != len(set_in):
        return ["docker-compose.ha.yml: REDIS_SENTINEL_DOWN_AFTER_MS is set in a place or a form this check cannot read"]
    (_, first), (_, second), (late, third) = sorted(values.items(), key=lambda kv: kv[1])
    bad = []
    if first != second:
        bad.append(f"the two early Sentinels differ ({first} and {second} ms): the later of them delays every failover")
    if not clear_of_questions(third - second):
        bad.append(f"the latest Sentinel is {third - second} ms later than the second, too close to the others or to one of "
                   f"their questions about every {ASK_MS[0]} to {ASK_MS[1]} ms (use 1500): {values}")
    if (late, str(third)) not in GUIDE_SET.findall(guide):
        bad.append(f"{GUIDE} does not tell existing installations to set {late} to {third}")
    return bad


def self_test() -> None:
    def ha(*values: int | None) -> str:
        return "services:\n" + "".join(
            f"  redis-sentinel-{i}:\n    container_name: siem-sentinel-ha-{i}\n    environment:\n      - A=b\n"
            + (f"      - REDIS_SENTINEL_DOWN_AFTER_MS={v}\n" if v else "") for i, v in enumerate(values, 1))
    entry = "sentinel down-after-milliseconds ${MASTER_NAME} ${REDIS_SENTINEL_DOWN_AFTER_MS:-5000}\n"
    guide = "docker exec siem-sentinel-ha-3 redis-cli -p 26379 sentinel set mymaster down-after-milliseconds {}\n"
    good = ha(None, None, 6500)
    ok = guide.format(6500)
    line = "      - REDIS_SENTINEL_DOWN_AFTER_MS=6500"
    assert problems(good, entry, ok) == []
    assert problems(ha(None, None, 7500), entry, guide.format(7500)) == []
    assert problems(good, entry, ok.replace("docker exec siem-sentinel-ha-3 redis-cli", "ask siem-sentinel-ha-3")) == []
    for form in ("REDIS_SENTINEL_DOWN_AFTER_MS: 6500", '"REDIS_SENTINEL_DOWN_AFTER_MS": 6500',
                 "'REDIS_SENTINEL_DOWN_AFTER_MS': '6500'",
                 '- "REDIS_SENTINEL_DOWN_AFTER_MS=6500"'):
        assert problems(good.replace(line, "      " + form), entry, ok) == [], form
    # one value in the block that all three share, however the key is written
    for key in ("REDIS_SENTINEL_DOWN_AFTER_MS", '"REDIS_SENTINEL_DOWN_AFTER_MS"', "'REDIS_SENTINEL_DOWN_AFTER_MS'"):
        shared = ha(None, None, None).replace("    environment:\n      - A=b\n", "    environment: *s\n")
        shared = shared.replace("    environment: *s\n", f"    environment: &s\n      A: b\n      {key}: 7000\n", 1)
        assert problems(shared, entry, guide.format(7000)), key
        both = shared.replace("ha-3\n    environment: *s\n", "ha-3\n    environment:\n      <<: *s\n"
                              "      REDIS_SENTINEL_DOWN_AFTER_MS: 6500\n")
        assert both != shared and problems(both, entry, ok), key
    flow = good.replace("    environment:\n      - A=b\n", "    environment: {REDIS_SENTINEL_DOWN_AFTER_MS: 7000}\n", 1)
    assert flow != good and problems(flow, entry, ok)
    for late in (None, 5500, 6000, 7000, 7200, 8100):
        assert problems(ha(None, None, late), entry, guide.format(late)), late
    for text, e, g in ((ha(None, 6000, 7500), entry, guide.format(7500)), (good, entry, guide.format(7000)), (good, entry, ""),
                       (ha(None, 6500), entry, ok), (good, entry.replace("5000", "6000"), ok), (good, "", ok)):
        assert problems(text, e, g), (text, e, g)
    print("[OK] check_ha_sentinel_timing self-test")


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        self_test()
        return 0
    bad = problems(*((ROOT / p).read_text(encoding="utf-8") for p in
                     ("infra/docker-compose.ha.yml", "infra/redis-sentinel-entrypoint.sh", GUIDE)))
    for b in bad:
        print(f"[FAIL] {b}")
    if not bad:
        print("[OK] HA Sentinel timing: two early Sentinels, one later, the guide gives the same value")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
