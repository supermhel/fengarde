- **ws6-inventory: the bus consumer is restarted when it dies.** It runs on a side thread beside the
  inventory API. Before, a failure there ended it for good: `Bus()` raising `MasterNotFoundError` while
  Sentinel was still electing a master, or the runner's worker thread ending. The API kept the process
  alive, so `restart: unless-stopped` never fired, and inventory updates stopped while the API still
  answered (review finding R3-1 of #327). Now `bus_consumer.run_supervised` restarts the consumer with
  capped back-off (1 s doubling to `INVENTORY_BUS_RESTART_BACKOFF_MAX_S`, default 30 s) and logs each
  restart. While it is down, the `/health` port 8006 is closed, so the container reports unhealthy. After
  `INVENTORY_BUS_MAX_RESTARTS` failures in a row (default 10), the process exits with code 1 so the restart
  policy acts. `runner.serve()` has a new opt-in, `fail_on_worker_death=True`: it raises `WorkerDied`
  when a worker thread ends, instead of blocking with no consumer. Only ws6 turns it on. Proven
  zero-infra by `services/ws6-inventory/test_bus_supervisor.py`: a killed worker is restarted and
  consumes again, `/health` is closed during the back-off, a message in flight is announced exactly
  once after the restart, the back-off is capped, the give-up exits the process. Against a live Redis
  Sentinel, ws6 was measured across a master kill and full restarts on 2026-12-24
  (`docs/reports/ha-recovery-2026-12-24.md`); no CI job repeats that yet.
