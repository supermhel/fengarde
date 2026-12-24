- `infra/redis-node-entrypoint.sh` (new), `infra/docker-compose.ha.yml`: a Redis node of the HA profile now keeps the
  role Sentinel gave it when it restarts. Before, all three took their role from the compose command line again, so a
  full restart after a failover brought `redis-1` back as master with the data it had when it died: with `redis-1`
  still down at the restart, everything the bus had accepted since the failover was gone.
  Proven live and without Docker (`tools/test_redis_node_entrypoint.py`); numbers in
  `docs/reports/ha-recovery-2026-12-24.md`. **When you upgrade a running HA stack:** no role is saved yet at the first
  start with this version, so make sure `redis-1` is the master before you run `make ha-up`
  (`docs/guides/running-the-stack.md` has the commands). The node's config file on its `/data` volume holds the Redis
  password, as the Sentinels' already does. Do not reset only the Sentinels' state after a failover: they
  would watch a replica and writes would stay refused (same guide, with the repair).
- `services/ws6-inventory/bus_consumer.py`: the new-device notification carries an `ingest_id` derived from the
  observation. Without one, WS-2 made up a new id for every delivery, so a notification delivered again after a Redis
  failover became a second event and a second `ot_new_device_on_segment` alert for one device. Test:
  `services/ws6-inventory/test_bus_consumer.py`.
- `services/ws1-collectors/main.py`: a Redis that refuses the demo seed at start no longer ends WS-1. After a full
  restart of the HA profile it exited there again and again until Redis took writes, and Docker's growing restart
  delay kept the syslog and HTTP listeners closed for longer than that. Only installs that keep the seed on were
  affected (`WS1_SEED_MOCK`, off in the hardened and homelab profiles). Test: `test_seed_switch.py`.
