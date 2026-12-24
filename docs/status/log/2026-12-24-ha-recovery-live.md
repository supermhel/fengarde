---
date: 2026-12-24
area: [ha, inventory-ot]
prs: []
claims: [cap-ha]
---
# HA recovery measured per service: failover, and a full restart after it

Recorded live run in one cloud container with Docker (all nodes on one machine), 50 rounds (25 before and 25 after the
fixes), not in CI. Numbers, commands and the setup's one deviation (OpenSearch) are in [the
report](../../reports/ha-recovery-2026-12-24.md).

| Item | Evidence | Level |
|---|---|---|
| After a master kill every service resumes by itself; no acknowledged event or sighting lost, none counted twice | `tools/ha_recovery_live.py --scenario failover`, 5 of 5 rounds before and 5 of 5 after the fixes | MEASURED (recorded run) |
| The WS-6 inventory consumer resumes by itself about 20 s after the kill, with every device, address and alert right | same rounds, read from its database | MEASURED (recorded run) |
| After a full restart that follows a failover the old master came back as master and writes were refused for 25 to 33 s. If it was still down at the restart, every event acknowledged since the failover was gone from the bus; if it had already rejoined, 1 of 4638 events was lost in 5 rounds | `tools/ha_recovery_live.py`: 20 of 20 restart rounds failed; in the 15 with the old master down, 174 to 240 acknowledged events a round were gone | WAS BROKEN, fixed |
| With `infra/redis-node-entrypoint.sh` the nodes keep their role: no acknowledged message was missing from the bus, and writes are refused for 5.6 to 9.0 s instead of 25 to 33 s. 5 of the 20 restart rounds lost one address interval each in the inventory (open item below) | `tools/test_redis_node_entrypoint.py` (gate); live: 15 of 20 restart rounds clean; the 5 with the restart 2 s after the failover failed on that interval | PROVEN (gate) and MEASURED |
| A redelivered new-device notification gave two alerts | `services/ws6-inventory/test_bus_consumer.py` (gate); live: 3 of 3 forced redeliveries gave two alerts before, 3 of 3 gave one after | WAS BROKEN, fixed |
| WS-1 ended when Redis refused the demo seed, and syslog stayed closed until Docker restarted it | `services/ws1-collectors/test_seed_switch.py` (gate) | WAS BROKEN, fixed |
| WS-6 leaves an address out of a device's history when an older sighting arrives after a newer one | 5 of 5 rounds in which the restart came 2 s after the failover | OPEN, described in the report |
| Repeated on the code merged with `main` at `e8b193e8` and at `49ab596b` | 8 of 8 rounds clean each time | MEASURED (recorded run) |
| Sentinel state reset after a failover: the Sentinels watch a replica, new clients cannot write, a restart does not heal it | tried live twice; warning and repair in `docs/guides/running-the-stack.md` | OPEN, documented |
| Power loss, separate hosts, a network partition | not tested | NOT PROVEN |
