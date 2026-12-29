"""Gate: one Sentinel of the HA profile is clearly later than the other two, so their votes cannot split three ways.

When the master dies, all three Sentinels lose their connection at the same moment, so with equal
`down-after-milliseconds` they notice within about 0.1 s of each other. If all three stand for election before one
hears another's request, each votes for itself and the next try comes only after 2 x failover-timeout (CI run 51747111449:
47 s). The rule here: the two early ones have the same value (the second one to notice decides when the failover
starts, so a later value there would slow every failover), and the third is 2000 ms or more later. infra/redis-sentinel-entrypoint.sh
explains it; docs/reports/ has the measurement.

Reads infra/docker-compose.ha.yml and the entrypoint's default as text, and checks that the guide gives existing
installations the same value. `--self-test` proves that it can fail.
"""
from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_ha_restart  # noqa: E402

GAP_MS = 2000
ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = "docs/guides/running-the-stack.md"
DEFAULT = re.compile(r"^sentinel down-after-milliseconds .*\$\{REDIS_SENTINEL_DOWN_AFTER_MS:-(\d+)\}", re.M)
SET = re.compile(r"^      (?:- REDIS_SENTINEL_DOWN_AFTER_MS=|REDIS_SENTINEL_DOWN_AFTER_MS: *)(\S+)")  # list or map form
# `docker exec <node> redis-cli -p 26379 ...` or the guide's `ask <node> -p 26379 ...` (Sentinels with a login)
GUIDE_SET = re.compile(r"(?:docker exec|ask) (siem-sentinel-ha-\d) (?:redis-cli )?-p 26379 "
                       r"sentinel set mymaster down-after-milliseconds (\d+)")
NAME = re.compile(r"^    container_name:\s*(\S+)")


def problems(ha_text: str, entrypoint: str, guide: str) -> list[str]:
    m = DEFAULT.search(entrypoint)
    if not m:
        return ["redis-sentinel-entrypoint.sh: no default for REDIS_SENTINEL_DOWN_AFTER_MS found"]
    values: dict[str, int] = {}
    for service, lines in check_ha_restart.blocks(ha_text).items():
        if not service.startswith("redis-sentinel-"):
            continue
        name = check_ha_restart.field(lines, NAME) or service
        raw = check_ha_restart.field(lines, SET) or m.group(1)
        if not raw.isdigit():
            return [f"{service}: REDIS_SENTINEL_DOWN_AFTER_MS={raw} is not a plain number"]
        values[name] = int(raw)
    if len(values) != 3:
        return [f"expected three Sentinels in docker-compose.ha.yml, found {sorted(values)}"]
    (_, first), (_, second), (late, third) = sorted(values.items(), key=lambda kv: kv[1])
    bad = []
    if first != second:
        bad.append(f"the two early Sentinels differ ({first} and {second} ms): the later of them delays every failover")
    if third - second < GAP_MS:
        bad.append(f"the latest Sentinel is only {third - second} ms later than the second ({GAP_MS} needed): {values}")
    if (late, str(third)) not in GUIDE_SET.findall(guide):
        bad.append(f"{GUIDE} does not tell existing installations to set {late} to {third}")
    return bad


def self_test() -> None:
    def ha(*values: int | None) -> str:
        return "services:\n" + "".join(
            f"  redis-sentinel-{i}:\n    container_name: siem-sentinel-ha-{i}\n    environment:\n      - A=b\n"
            + (f"      - REDIS_SENTINEL_DOWN_AFTER_MS={v}\n" if v else "") for i, v in enumerate(values, 1))
    entry = "sentinel down-after-milliseconds ${MASTER_NAME} ${REDIS_SENTINEL_DOWN_AFTER_MS:-5000}\n"
    guide = "docker exec siem-sentinel-ha-3 redis-cli -p 26379 sentinel set mymaster down-after-milliseconds 7000\n"
    assert problems(ha(None, None, 7000), entry, guide) == []
    as_map = ha(None, None, 7000).replace("- REDIS_SENTINEL_DOWN_AFTER_MS=", "REDIS_SENTINEL_DOWN_AFTER_MS: ")
    assert problems(as_map, entry, guide.replace("docker exec siem-sentinel-ha-3 redis-cli", "ask siem-sentinel-ha-3")) == []
    for text, e, g in ((ha(None, None, None), entry, guide), (ha(None, None, 5500), entry, guide),
                       (ha(None, 6000, 8000), entry, guide),
                       (ha(None, None, 7500), entry, guide), (ha(None, 7000), entry, guide), (ha(None, None, 7000), entry, ""),
                       (ha(None, None, 7000), entry.replace("5000", "6000"), guide), (ha(None, None, 7000), "", guide)):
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
