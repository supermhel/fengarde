- `make ha-recovery` (`tools/ha_recovery_live.py`, in-network half `tools/ha_recovery_probe.py`): sends numbered
  events and inventory sightings through the live HA profile, kills the Redis master, optionally restarts all
  Redis and Sentinel nodes or the whole stack, and counts at every service what is missing or there twice. Four
  scenarios, five rounds each by default, with the spread. Needs `INVENTORY_BASELINE_SECONDS=0 make ha-up`. It
  restarts containers, so not for a stack in use. The verdict is tested without Docker
  (`tools/test_ha_recovery.py`: every planted loss or doubling must fail it). No CI job runs the live part yet, and it covers
  one Docker host only, not separate machines or a network partition.
