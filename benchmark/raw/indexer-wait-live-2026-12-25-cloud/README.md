# Raw files: the indexer waits for the setup, live run of 2026-12-25, cloud machine

The numbers behind `docs/reports/indexer-wait-live-2026-12-25.md`. Shared cloud machine: 4 vCPU Intel Xeon 2.10 GHz
(KVM), 15.7 GiB RAM, no swap, kernel 6.18.44, Docker 29.10.2, Compose 5.8.1. All times are UTC. "fix" is commit
`ee1ef943`, "main" is `311db01e`.

| Path | What it holds |
|---|---|
| `1-base-fix/`, `2-base-main/` | 5 and 2 starts on empty volumes. `runN.txt`: the measurement, once early and once after the first checkpoint; `.events.txt`: Docker's own start and end events; `.provision.txt`; `.ws3-warnings.txt` |
| `3-ha-fix/`, `3-ha-main/` | 2 and 2 starts of the HA profile |
| `3-ha-fix-attempt1/` | the first two HA starts. The measuring tool asked for OpenSearch on a host port that this profile does not publish, so "data indices: 0" and "stored=0" there mean "not read". `run2-reread.txt` is run 2 read again with the right address |
| `4-setup-fails/` | `a` no answer within 20 s, `b` a refusal that stays, `c` a refusal that ends by itself, `d` OpenSearch never healthy; a picture of the console during `a` |
| `5-upgrade/` | `racy` main as it is, `clean` main with right indices, `blocked` like `clean` with a refused setup; a console page that was open before |
| `6-restart/restart.txt` | the restarts. For its first three steps `poll.py` printed only when a request began, so "0.0 s" there is no measurement; from `p6-re2` on it is the kept version |
| `7-guide-checks/` | run while the guides were corrected: OpenSearch that exits or stays unhealthy, and `backup.py` without and with an audit log |
| `scripts/` | what was run. `cloud.yml`, `cloud-ha.yml`: the machine's overlays |

In the output, `indexer_after_setup: false` after a plain `up -d` in `6-restart/` only means that the setup ran again beside an
indexer that kept running.

Left out: image build logs, `up` progress output except its last lines, preflight output except one, and the half of
`cloud.yml` that made image builds trust this session's network. The evidence sealer's copies from the upgrade
stayed on the machine. No number in the kept files was changed.
