# Raw records of the HA recovery rounds, 2026-12-24

`rounds.tar.xz` holds one JSON file per round (75), exactly as `tools/ha_recovery_live.py --out` wrote it. The report is
[ha-recovery-2026-12-24](../../ha-recovery-2026-12-24.md). All addresses, MACs and ids are test traffic.

| Folder in the archive | Rounds | Code |
|---|---|---|
| `before`, `before-after-s-2` | 20 + 5 | `main` at `d44b1581` |
| `after`, `after-after-s-2` | 20 + 5 | this branch: `main` at `a53149d1` and the three fixes |
| `merged-e8b193e8` | 8 | the branch with `main` `e8b193e8` merged in |
| `merged-49ab596b` | 8 | the branch with `main` `49ab596b` merged in |
| `after-sentinel-repair` | 1 | as `merged-49ab596b`, after a Sentinel reset and its repair |
| `what-if-spool-on`, `what-if-sync-delay-0` | 3 + 3 | as `after`, with that one setting changed |
| `planted-ws6-pinned`, `planted-ws6-no-refresh` | 1 + 1 | as `after`, with that defect planted in WS-6 |

`before-after-s-2` and `after-after-s-2` are the rounds with `--after-s 2`.

Every counted round has its record. Not here, because the report's tables do not use them:

- round 4 of `cluster-restart` "before": the machine was paused during it, so it never wrote a record;
- six rounds with an earlier version of the tool (5 `failover`, 1 `cluster-restart`), and the trial rounds before them;
- the forced redeliveries and the Sentinel resets, which are single commands and not rounds of this tool.

The records can be judged again, from the root of the repository and without Docker. This checks the archive's sha256 and
prints for each round how many problems the verdict finds:

```sh
python docs/reports/data/ha-recovery-2026-12-24/judge.py
```

To unpack the files (43 MB):

```sh
mkdir rounds
tar -xJf docs/reports/data/ha-recovery-2026-12-24/rounds.tar.xz -C rounds
```

sha256 of `rounds.tar.xz`: `e985d43ae10882fd6c0614a41680ac9250b145afaba87f88617ac84aa2216094`
